"""Kubernetes backend: one pod per call, optional warm pools, a janitor."""

from __future__ import annotations

import logging
import os
import secrets
import threading
import time
from datetime import UTC, datetime

from kubernetes import client, config, watch
from kubernetes.client.rest import ApiException
from kubernetes.stream import stream

from ..config import Config, ImageConfig, NetworkProfile, PoolConfig, RuntimeConfig
from ..podspec import (
    CONTAINER,
    LABEL_CALL,
    LABEL_MANAGED,
    LABEL_POOL,
    LABEL_STATE,
    MANAGED_BY,
    build_pod,
    pool_label,
)
from .base import BackendError, ExecOutcome, Lease

log = logging.getLogger(__name__)

FATAL_WAITING = {
    "ErrImagePull", "ImagePullBackOff", "InvalidImageName", "CreateContainerConfigError",
    "CreateContainerError", "RunContainerError", "ErrImageNeverPull",
}


def _age_seconds(pod) -> float:
    ts = pod.metadata.creation_timestamp
    if ts is None:
        return 0.0
    return (datetime.now(UTC) - ts).total_seconds()


def _container_running(pod) -> bool:
    if pod.status is None or pod.status.phase != "Running" or pod.metadata.deletion_timestamp:
        return False
    for cs in pod.status.container_statuses or []:
        if cs.name == CONTAINER:
            return cs.state is not None and cs.state.running is not None
    return False


class KubeBackend:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.ns = cfg.sandbox_namespace
        try:
            config.load_incluster_config()
        except config.ConfigException:
            config.load_kube_config()
        self.core = client.CoreV1Api()
        self.pools: dict[str, PoolConfig] = {p.key: p for p in cfg.pools}
        self.owner = os.environ.get("POD_NAME", "agent-sandbox")
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._threads: list[threading.Thread] = []

    # ------------------------------------------------------------ lifecycle

    def start(self) -> None:
        if self.pools:
            self._spawn(self._pool_loop, "warm-pool")
        self._spawn(self._janitor_loop, "janitor")

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def _spawn(self, fn, name):
        t = threading.Thread(target=fn, name=name, daemon=True)
        t.start()
        self._threads.append(t)

    def pool_keys(self) -> list[str]:
        return list(self.pools)

    # --------------------------------------------------------------- leases

    def _deadline(self, timeout_s: float) -> int:
        lim = self.cfg.limits
        return int(timeout_s + lim.kill_grace_seconds + self.cfg.pod_startup_timeout_seconds + 30)

    def acquire(self, call_id: str, runtime: RuntimeConfig, profile: NetworkProfile, image_key: str,
                image: ImageConfig, timeout_s: float, allow_warm: bool, session_id: str | None = None) -> Lease:
        key = f"{runtime.name}.{profile.name}.{image_key}"
        # Session pods live for the session's TTL, longer than a warm pod's
        # deadline allows, so they are always created fresh.
        if allow_warm and not session_id and key in self.pools:
            lease = self._claim(key, call_id, runtime, profile)
            if lease:
                return lease
            log.info("warm pool %s empty, cold starting call %s", key, call_id)

        name = f"sbx-s-{session_id}" if session_id else f"sbx-{call_id}"
        manifest = build_pod(self.cfg, name=name, runtime=runtime, profile=profile, image=image,
                             call_id=call_id, deadline_seconds=self._deadline(timeout_s), session_id=session_id)
        manifest["metadata"]["annotations"]["agent-sandbox.dev/owner"] = self.owner
        t0 = time.monotonic()
        try:
            self.core.create_namespaced_pod(self.ns, manifest)
        except ApiException as e:
            raise BackendError(f"pod create rejected: {e.status} {e.reason}: {_api_message(e)}") from e
        try:
            self._wait_running(name, self.cfg.pod_startup_timeout_seconds)
        except BackendError:
            self._delete(name)
            raise
        return Lease(pod=name, warm=False, runtime=runtime, profile=profile, claimed_at=time.time(),
                     pod_ready_ms=(time.monotonic() - t0) * 1000)

    def _claim(self, key: str, call_id: str, runtime: RuntimeConfig, profile: NetworkProfile) -> Lease | None:
        sel = f"{LABEL_POOL}={pool_label(key)},{LABEL_STATE}=warm"
        pods = [p for p in self.core.list_namespaced_pod(self.ns, label_selector=sel).items if _container_running(p)]
        pods.sort(key=lambda p: p.metadata.creation_timestamp)
        for p in pods:
            body = {"metadata": {
                "resourceVersion": p.metadata.resource_version,
                "labels": {LABEL_STATE: "claimed", LABEL_CALL: call_id},
                "annotations": {"agent-sandbox.dev/owner": self.owner},
            }}
            try:
                self.core.patch_namespaced_pod(p.metadata.name, self.ns, body)
            except ApiException as e:
                if e.status in (404, 409):  # someone else got it first, or it just went away
                    continue
                raise BackendError(f"claim failed: {e.status} {_api_message(e)}") from e
            self._wake.set()
            return Lease(pod=p.metadata.name, warm=True, runtime=runtime, profile=profile,
                         claimed_at=time.time(), pod_ready_ms=0.0)
        self._wake.set()
        return None

    def _wait_running(self, name: str, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        w = watch.Watch()
        try:
            for ev in w.stream(self.core.list_namespaced_pod, self.ns, field_selector=f"metadata.name={name}",
                               timeout_seconds=max(1, int(timeout))):
                pod = ev["object"]
                if _container_running(pod):
                    return
                st = pod.status
                if st and st.phase in ("Failed", "Succeeded"):
                    raise BackendError(f"pod {name} ended before use: {st.phase} {st.reason or ''} {st.message or ''}")
                for cs in (st.container_statuses or []) if st else []:
                    waiting = cs.state.waiting if cs.state else None
                    if waiting and waiting.reason in FATAL_WAITING:
                        raise BackendError(f"pod {name}: {waiting.reason}: {waiting.message or ''}")
                for cond in (st.conditions or []) if st else []:
                    if cond.type == "PodScheduled" and cond.status == "False" and cond.reason == "Unschedulable":
                        if time.monotonic() > deadline - timeout / 2:
                            raise BackendError(f"pod {name} unschedulable: {cond.message}")
                if time.monotonic() > deadline:
                    break
        finally:
            w.stop()
        raise BackendError(
            f"pod {name} not running after {timeout:.0f}s; check `kubectl -n {self.ns} describe pod {name}` "
            "(a missing RuntimeClass handler or seccomp profile shows up as FailedCreatePodSandBox)"
        )

    def run(self, lease: Lease, argv: list[str], stdin: bytes, timeout_s: float) -> ExecOutcome:
        # stream() swaps call_api on the ApiClient it is given, so each exec
        # gets its own client instead of racing the shared one.
        api = client.CoreV1Api(client.ApiClient())
        try:
            resp = stream(api.connect_get_namespaced_pod_exec, lease.pod, self.ns, container=CONTAINER,
                          command=argv, stdin=True, stdout=True, stderr=True, tty=False,
                          _preload_content=False, binary=True)
        except ApiException as e:
            raise BackendError(f"exec into {lease.pod} failed: {e.status} {_api_message(e)}") from e

        out, err = bytearray(), bytearray()
        deadline = time.monotonic() + timeout_s
        try:
            for i in range(0, len(stdin), 1 << 20):
                resp.write_stdin(stdin[i:i + (1 << 20)])
            while resp.is_open():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                resp.update(timeout=min(1.0, remaining))
                if resp.peek_stdout():
                    out += resp.read_stdout()
                if resp.peek_stderr():
                    err += resp.read_stderr()
            timed_out = resp.is_open()
            out += resp.read_stdout(timeout=0) or b""
            err += resp.read_stderr(timeout=0) or b""
        finally:
            resp.close()
        rc = None
        if not timed_out:
            try:
                rc = resp.returncode
            except Exception:  # empty or malformed status channel
                rc = None
        return ExecOutcome(bytes(out), bytes(err), rc, timed_out)

    def release(self, lease: Lease) -> None:
        self._delete(lease.pod)
        self._wake.set()

    def _delete(self, name: str) -> None:
        try:
            self.core.delete_namespaced_pod(name, self.ns, grace_period_seconds=0, propagation_policy="Background")
        except ApiException as e:
            if e.status != 404:
                log.error("delete %s failed: %s", name, e)

    # ----------------------------------------------------------- warm pools

    def _pool_loop(self) -> None:
        while not self._stop.is_set():
            for key, pool in self.pools.items():
                try:
                    self._reconcile_pool(key, pool)
                except Exception:
                    log.exception("pool %s reconcile failed", key)
            self._wake.wait(5)
            self._wake.clear()

    def _reconcile_pool(self, key: str, pool: PoolConfig) -> None:
        sel = f"{LABEL_POOL}={pool_label(key)},{LABEL_STATE}=warm"
        pods = self.core.list_namespaced_pod(self.ns, label_selector=sel).items
        alive = []
        for p in pods:
            if p.metadata.deletion_timestamp or (p.status and p.status.phase in ("Failed", "Succeeded")):
                continue
            if _age_seconds(p) > pool.max_idle_seconds:
                self._delete(p.metadata.name)  # recycle before activeDeadlineSeconds can bite mid-call
                continue
            alive.append(p)
        runtime = self.cfg.runtime(pool.runtime)
        profile = self.cfg.profile(pool.network_profile)
        image = self.cfg.images[pool.image]
        for _ in range(pool.size - len(alive)):
            name = f"sbx-w-{secrets.token_hex(5)}"
            manifest = build_pod(
                self.cfg, name=name, runtime=runtime, profile=profile, image=image, call_id=None,
                deadline_seconds=pool.max_idle_seconds + self._deadline(self.cfg.limits.max_timeout_seconds),
                pool_key=key,
            )
            try:
                self.core.create_namespaced_pod(self.ns, manifest)
            except ApiException as e:
                log.error("pool %s: create failed: %s %s", key, e.status, _api_message(e))
                return

    # -------------------------------------------------------------- janitor

    def _janitor_loop(self) -> None:
        max_call = self._deadline(self.cfg.limits.max_timeout_seconds) + 60
        max_session = self._deadline(self.cfg.sessions.max_ttl_seconds) + 120
        valid_pools = {pool_label(k) for k in self.pools}
        while not self._stop.wait(self.cfg.janitor_interval_seconds):
            try:
                pods = self.core.list_namespaced_pod(self.ns, label_selector=f"{LABEL_MANAGED}={MANAGED_BY}").items
            except ApiException as e:
                log.error("janitor list failed: %s", e)
                continue
            for p in pods:
                if p.metadata.deletion_timestamp:
                    continue
                labels = p.metadata.labels or {}
                reason = None
                if p.status and p.status.phase in ("Failed", "Succeeded"):
                    reason = f"phase {p.status.phase}"
                elif labels.get(LABEL_STATE) == "claimed" and _age_seconds(p) > max_call:
                    reason = "claimed pod outlived the longest possible call"
                elif labels.get(LABEL_STATE) == "session" and _age_seconds(p) > max_session:
                    reason = "session pod outlived the longest possible session"
                elif labels.get(LABEL_STATE) == "warm" and labels.get(LABEL_POOL) not in valid_pools:
                    reason = "warm pod for a pool that is no longer configured"
                if reason:
                    log.info("janitor: deleting %s (%s)", p.metadata.name, reason)
                    self._delete(p.metadata.name)


def _api_message(e: ApiException) -> str:
    import json
    try:
        return json.loads(e.body).get("message", "")
    except Exception:
        return str(e.body)[:300]
