"""Falco source, for gVisor pods.

Host eBPF can't see inside gVisor: the app's syscalls are served by the
Sentry, a user-space kernel. gVisor exposes its own runtime-monitoring stream
of those syscalls, and Falco's gVisor engine consumes it. Falco then posts
matching events to POST /v1/audit/falco (http_output), where this parser
turns them into the same AuditEvent shape the other sources produce.

The rules that decide what gets posted are in deploy/falco/agent-sandbox-rules.yaml.
"""

from __future__ import annotations

from ..models import AuditEvent


def parse_falco(obj: dict, namespace: str) -> AuditEvent | None:
    f = obj.get("output_fields") or {}
    if f.get("k8s.ns.name") != namespace:
        return None
    tags = set(obj.get("tags") or [])
    kind = "exec" if "exec" in tags else "file" if "file" in tags else "connect" if "network" in tags else "syscall"
    ev = AuditEvent(
        time=obj.get("time", ""), source="falco", kind=kind, pod=f.get("k8s.pod.name"),
        pid=f.get("proc.pid"), uid=f.get("user.uid"), binary=f.get("proc.exepath"),
        args=f.get("proc.cmdline"), policy=obj.get("rule"), syscall=f.get("evt.type"),
    )
    if kind == "file":
        ev.path = f.get("fd.name")
    elif kind == "connect":
        ev.dest_ip = f.get("fd.sip")
        ev.dest_port = f.get("fd.sport")
        ev.protocol = f.get("fd.l4proto")
    res = f.get("evt.res")
    if isinstance(res, str) and res not in ("SUCCESS", ""):
        ev.verdict = "failed"
        ev.errno = res
    return ev
