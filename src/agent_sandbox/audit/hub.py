"""Collects audit events from all sources and hands each call its own slice.

Sources push normalized events keyed by pod name. A call registers its pod
with begin(); events for that pod are attached to the call from then on.
Pod names are unique per call (pods are never reused), so the pod name is the
join key. The call-id label on the pod is kept as a second check.

After the call, finish() waits a short settle window so events that are still
in flight (Tetragon's export buffer, Hubble relay) make it into the response.
Anything later lands in the call record, readable via GET /v1/calls/{id}.
"""

from __future__ import annotations

import collections
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime

from ..models import AuditEvent


def parse_time(ts: str | None) -> float | None:
    if not ts:
        return None
    try:
        # Tetragon/Hubble use RFC3339 with nanoseconds; Python wants at most micro.
        ts = ts.replace("Z", "+00:00")
        if "." in ts:
            head, _, rest = ts.partition(".")
            n = 0
            while n < len(rest) and rest[n].isdigit():
                n += 1
            frac, tz = rest[:n], rest[n:]
            ts = f"{head}.{frac[:6]}{tz}"
        return datetime.fromisoformat(ts).timestamp()
    except ValueError:
        return None


@dataclass
class CallTrack:
    call_id: str
    pod: str
    since: float | None  # wall clock; None means "everything from this pod"
    slack: float = 1.0   # allowed clock skew between node and server
    events: list[AuditEvent] = field(default_factory=list)
    dropped: int = 0
    finished: bool = False
    saw_runner_exit: bool = False


class AuditHub:
    def __init__(self, max_events_per_call: int = 2000, recent_calls: int = 500, orphan_ttl: float = 120,
                 exit_grace: float = 1.5):
        self.max_events = max_events_per_call
        # After the runner's exit event, keep collecting this long: Hubble's
        # DNS proxy events and Tetragon's kprobe events can arrive after it.
        self.exit_grace = exit_grace
        self._lock = threading.Condition()
        # A one-shot pod has one track. A session pod has one per call, in
        # order; an event goes to the latest call that had started by then.
        self._by_pod: dict[str, list[CallTrack]] = {}
        self._calls: collections.OrderedDict[str, CallTrack] = collections.OrderedDict()
        self._recent = recent_calls
        # Events for pods nobody has claimed yet (warm pods, or a race where
        # the event beats begin()). Kept briefly so begin() can pick them up.
        self._orphans: dict[str, collections.deque] = collections.defaultdict(lambda: collections.deque(maxlen=500))
        self._orphan_ttl = orphan_ttl
        self.sources: list = []
        self.stats = collections.Counter()

    def add_source(self, source) -> None:
        self.sources.append(source)

    def start(self) -> None:
        for s in self.sources:
            s.start(self)

    @property
    def active_sources(self) -> list[str]:
        return [s.name for s in self.sources if getattr(s, "healthy", True)]

    # ------------------------------------------------------------- ingest

    def ingest(self, ev: AuditEvent) -> None:
        if not ev.pod:
            return
        self.stats[f"{ev.source}.{ev.kind}"] += 1
        with self._lock:
            tracks = self._by_pod.get(ev.pod)
            if not tracks:
                q = self._orphans[ev.pod]
                q.append((time.time(), ev))
                return
            self._append(self._route(tracks, ev), ev)
            self._lock.notify_all()

    @staticmethod
    def _route(tracks: list[CallTrack], ev: AuditEvent) -> CallTrack:
        if len(tracks) == 1:
            return tracks[0]
        t = parse_time(ev.time)
        if t is None:
            return tracks[-1]
        for track in reversed(tracks):
            if track.since is None or t >= track.since - track.slack:
                return track
        return tracks[0]

    def _append(self, track: CallTrack, ev: AuditEvent) -> None:
        if track.since is not None:
            t = parse_time(ev.time)
            if t is not None and t < track.since - track.slack:
                return
        if ev.kind == "exit" and ev.args and "runner.py run" in ev.args:
            track.saw_runner_exit = True
        if len(track.events) >= self.max_events:
            track.dropped += 1
            return
        track.events.append(ev)

    # ------------------------------------------------------------ per call

    def begin(self, pod: str, call_id: str, since: float | None, slack: float = 1.0) -> None:
        with self._lock:
            track = CallTrack(call_id=call_id, pod=pod, since=since, slack=slack)
            tracks = self._by_pod.setdefault(pod, [])
            tracks.append(track)
            del tracks[:-64]  # long sessions: keep routing state bounded
            self._calls[call_id] = track
            while len(self._calls) > self._recent:
                _, old = self._calls.popitem(last=False)
                rest = [t for t in self._by_pod.get(old.pod, []) if t is not old]
                if rest:
                    self._by_pod[old.pod] = rest
                else:
                    self._by_pod.pop(old.pod, None)
            for _, ev in self._orphans.pop(pod, ()):
                self._append(track, ev)
            self._gc_orphans()

    def add(self, call_id: str, ev: AuditEvent) -> None:
        """Server-side events (pod created, deadline fired, ...)."""
        with self._lock:
            track = self._calls.get(call_id)
            if track:
                self._append(track, ev)

    def finish(self, call_id: str, settle_s: float, wait_for_runner_exit: bool) -> tuple[list[AuditEvent], int, float]:
        t0 = time.monotonic()
        with self._lock:
            track = self._calls.get(call_id)
            if track is None:
                return [], 0, 0.0
            deadline = t0 + settle_s
            # With a process-level source we know a good stopping point: the
            # exit event of the runner's exec, plus a grace period for events
            # that trail it (Hubble L7 via the relay, Tetragon kprobes).
            # Otherwise wait the full window. Every ingest notifies this
            # condition, so the wait loops on the clock, never on a wake-up:
            # waking up early here is how runc calls used to lose those events.
            end = deadline
            grace_set = False
            while True:
                now = time.monotonic()
                if not grace_set and wait_for_runner_exit and track.saw_runner_exit:
                    end = min(deadline, now + self.exit_grace)
                    grace_set = True
                if now >= end:
                    break
                self._lock.wait(timeout=end - now)
            track.finished = True
            events = sorted(track.events, key=lambda e: (parse_time(e.time) or 0.0))
            return events, track.dropped, (time.monotonic() - t0) * 1000

    def call_events(self, call_id: str) -> tuple[list[AuditEvent], int] | None:
        with self._lock:
            track = self._calls.get(call_id)
            if track is None:
                return None
            return sorted(track.events, key=lambda e: (parse_time(e.time) or 0.0)), track.dropped

    def _gc_orphans(self) -> None:
        cutoff = time.time() - self._orphan_ttl
        for pod in [p for p, q in self._orphans.items() if not q or q[-1][0] < cutoff]:
            self._orphans.pop(pod, None)
