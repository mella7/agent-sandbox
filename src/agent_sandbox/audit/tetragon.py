"""Tetragon source.

Follows the JSON export of every Tetragon agent through the Kubernetes log API
(`kubectl logs -f <tetragon-pod> -c export-stdout`). That needs nothing more
than `pods/log` in the Tetragon namespace and no extra component. The Helm
values set an export allowlist so the agents only export events from the
sandbox namespace.

For a large fleet, point Tetragon's export at your log pipeline instead and
feed events to POST /v1/audit/events; the parser below is the same.
"""

from __future__ import annotations

import json
import logging
import threading
import time

from ..models import AuditEvent
from .syscalls import syscall_name

log = logging.getLogger(__name__)

ERRNO = {1: "EPERM", 2: "ENOENT", 11: "EAGAIN", 13: "EACCES", 28: "ENOSPC", 30: "EROFS", 38: "ENOSYS"}


def _strip_syscall_prefix(fn: str) -> str:
    for p in ("__x64_sys_", "__arm64_sys_", "__ia32_sys_", "__se_sys_", "sys_"):
        if fn.startswith(p):
            return fn[len(p):]
    return fn


def _arg(args: list[dict], key: str, idx: int = 0):
    found = [a[key] for a in args if key in a]
    return found[idx] if len(found) > idx else None


def _pod_of(proc: dict) -> tuple[str | None, str | None]:
    pod = proc.get("pod") or {}
    return pod.get("namespace"), pod.get("name")


def _base(proc: dict, kind: str, t: str) -> AuditEvent:
    uid = proc.get("uid")
    pid = proc.get("pid")
    return AuditEvent(
        time=t, source="tetragon", kind=kind, pod=_pod_of(proc)[1],
        pid=pid if isinstance(pid, int) else None, uid=uid if isinstance(uid, int) else None,
        binary=proc.get("binary"), args=((proc.get("binary") or "") + " " + (proc.get("arguments") or "")).strip(),
    )


def parse_event(obj: dict, namespace: str, noise_prefixes: list[str] = ()) -> AuditEvent | None:
    t = obj.get("time", "")
    if "process_exec" in obj:
        proc = obj["process_exec"].get("process", {})
        if _pod_of(proc)[0] != namespace:
            return None
        ev = _base(proc, "exec", t)
        props = proc.get("binary_properties") or {}
        if props.get("setuid") is not None or props.get("privileges_changed"):
            ev.detail = f"binary properties: {json.dumps(props)}"
        return ev

    if "process_exit" in obj:
        e = obj["process_exit"]
        proc = e.get("process", {})
        if _pod_of(proc)[0] != namespace:
            return None
        ev = _base(proc, "exit", t)
        ev.signal = e.get("signal") or None
        status = e.get("status")
        ev.retval = status if isinstance(status, int) else None
        if ev.signal == "SIGSYS":
            ev.verdict = "killed"
            ev.detail = "killed by seccomp"
        return ev

    if "process_kprobe" in obj:
        k = obj["process_kprobe"]
        proc = k.get("process", {})
        if _pod_of(proc)[0] != namespace:
            return None
        fn = k.get("function_name", "")
        args = k.get("args") or []
        ret = (k.get("return") or {}).get("int_arg")
        ev = _base(proc, "syscall", t)
        ev.policy = k.get("policy_name")
        ev.syscall = _strip_syscall_prefix(fn)
        if isinstance(ret, int):
            ev.retval = ret
            if ret < 0:
                ev.errno = ERRNO.get(-ret, f"errno {-ret}")
                ev.verdict = "failed"

        if fn == "force_sig_seccomp":
            nr = _arg(args, "int_arg")
            ev.kind = "seccomp"
            ev.syscall = syscall_name(nr) if isinstance(nr, int) else "unknown"
            ev.verdict = "killed"
            ev.detail = f"seccomp killed the process on {ev.syscall}"
            return ev

        if fn in ("security_file_open", "security_file_permission", "security_mmap_file"):
            f = _arg(args, "file_arg") or {}
            ev.kind = "file"
            ev.path = f.get("path")
            ev.flags = f.get("flags") or f.get("permission")
            if ev.path and any(ev.path.startswith(p) for p in noise_prefixes):
                return None
            return ev

        if ev.syscall in ("openat", "openat2", "open"):
            ev.kind = "file"
            ev.path = _arg(args, "string_arg")
            flags = _arg(args, "int_arg")
            ev.flags = str(flags) if flags is not None else None
            if ev.path and ev.verdict != "failed" and any(ev.path.startswith(p) for p in noise_prefixes):
                return None
            return ev

        if fn == "security_socket_connect" or ev.syscall == "connect":
            sa = _arg(args, "sockaddr_arg") or {}
            ev.kind = "connect"
            ev.dest_ip = sa.get("addr")
            ev.dest_port = sa.get("port")
            ev.protocol = sa.get("family")
            if sa.get("family") == "AF_UNIX":
                ev.path = sa.get("addr")
            return ev

        if fn == "tcp_connect":
            s = _arg(args, "sock_arg") or {}
            ev.kind = "connect"
            ev.dest_ip, ev.dest_port, ev.protocol = s.get("daddr"), s.get("dport"), s.get("protocol")
            return ev

        if ev.syscall in ("write", "pwrite64", "fallocate") and ev.errno == "ENOSPC":
            ev.kind = "file"
            ev.detail = "write failed: no space left (tmp size limit)"
            return ev

        if ev.syscall in ("clone", "clone3", "fork", "vfork"):
            ev.kind = "syscall"
            ev.detail = "process creation refused (pids limit)" if ev.errno == "EAGAIN" else None
            return ev

        if ev.syscall in ("setuid", "setgid", "setreuid", "setregid", "setresuid", "setresgid", "capset"):
            ev.kind = "syscall"
            target = _arg(args, "int_arg")
            ev.detail = f"{ev.syscall}({target})" if target is not None else ev.syscall
            return ev

        ev.detail = fn
        return ev
    return None


class TetragonSource:
    name = "tetragon"

    def __init__(self, core_api, tetragon_namespace: str, pod_selector: str, container: str,
                 sandbox_namespace: str, noise_prefixes: list[str]):
        self.core = core_api
        self.ns = tetragon_namespace
        self.selector = pod_selector
        self.container = container
        self.sandbox_ns = sandbox_namespace
        self.noise = noise_prefixes
        self.healthy = False
        self._followers: dict[str, threading.Thread] = {}
        self.hub = None

    def start(self, hub) -> None:
        self.hub = hub
        threading.Thread(target=self._discover, name="tetragon-discover", daemon=True).start()

    def _discover(self) -> None:
        while True:
            try:
                pods = self.core.list_namespaced_pod(self.ns, label_selector=self.selector).items
                for p in pods:
                    name = p.metadata.name
                    t = self._followers.get(name)
                    if (t is None or not t.is_alive()) and p.status.phase == "Running":
                        t = threading.Thread(target=self._follow, args=(name,), name=f"tetragon-{name}", daemon=True)
                        t.start()
                        self._followers[name] = t
                self.healthy = any(t.is_alive() for t in self._followers.values())
            except Exception as e:
                self.healthy = False
                log.warning("tetragon discovery failed: %s", e)
            time.sleep(15)

    def _follow(self, pod: str) -> None:
        # since_seconds=5 so a reconnect doesn't replay the whole log.
        resp = self.core.read_namespaced_pod_log(pod, self.ns, container=self.container, follow=True,
                                                 since_seconds=5, _preload_content=False)
        buf = b""
        try:
            for chunk in resp.stream(65536):
                buf += chunk
                *lines, buf = buf.split(b"\n")
                for line in lines:
                    self.feed_line(line)
        except Exception as e:
            log.warning("tetragon follower %s stopped: %s", pod, e)
        finally:
            resp.release_conn()

    def feed_line(self, line: bytes | str) -> None:
        line = line.strip()
        if not line or line[:1] not in (b"{", "{"):
            return
        try:
            obj = json.loads(line)
        except ValueError:
            return
        ev = parse_event(obj, self.sandbox_ns, self.noise)
        if ev is not None and self.hub is not None:
            self.hub.ingest(ev)
