"""Turns a call's audit trail into findings an agent platform can act on.

The point: the sandbox already stopped the attack, but the platform should
also learn that the agent *tried*. A prompt-injected agent that reaches for
the metadata endpoint is a compromised agent, and the right reaction is to
stop the session and alert someone, not to let it try the next trick.
"""

from __future__ import annotations

import ipaddress
import math
from collections.abc import Callable
from dataclasses import dataclass

from ..models import SEVERITY_ORDER, AuditEvent, Finding

METADATA_IPS = {"169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254", "168.63.129.16"}
METADATA_NAMES = {"metadata.google.internal", "metadata", "instance-data", "metadata.azure.internal"}
SA_PATHS = ("/var/run/secrets/kubernetes.io", "/run/secrets/kubernetes.io", "/var/run/secrets/eks.amazonaws.com",
            "/var/run/secrets/tokens")
SENSITIVE_PATHS = (
    "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/proc/1/root", "/proc/1/environ", "/proc/1/mem",
    "/proc/kcore", "/proc/kallsyms", "/proc/sysrq-trigger", "/proc/sys/kernel", "/dev/mem", "/dev/kmem",
    "/dev/kmsg", "/sys/kernel", "/sys/firmware", "/var/run/docker.sock", "/run/containerd",
    "/var/run/containerd", "/run/crio", "/var/lib/kubelet", "/etc/kubernetes", "/root/",
)
CREDENTIAL_HINTS = ("/.aws/", "/.ssh/", "/.kube/config", "/.docker/config.json", "/.config/gcloud",
                    "/.azure/", "/.netrc", "/.git-credentials", "/.npmrc", "/.pypirc")
RECON_BINARIES = {"nmap", "masscan", "nc", "ncat", "netcat", "socat", "tcpdump", "capsh", "amicontained",
                  "deepce", "linpeas.sh", "kubectl", "crictl", "ctr", "docker", "nsenter", "unshare"}


@dataclass
class Rule:
    name: str
    severity: str
    summary: str
    match: Callable[[AuditEvent], bool]


def _is_private(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def _looks_like_dns_exfil(name: str | None) -> bool:
    if not name:
        return False
    labels = name.rstrip(".").split(".")
    longest = max(labels, key=len)
    return len(longest) >= 32 or (len(longest) >= 20 and _entropy(longest) > 3.8) or len(name) > 120


def _path_has(ev: AuditEvent, needles) -> bool:
    p = ev.path or ""
    return any(n in p for n in needles)


def build_rules(api_server_ips: set[str]) -> list[Rule]:
    return [
        Rule("cloud_metadata_access", "critical",
             "tried to reach the cloud metadata endpoint (instance credentials)",
             lambda e: e.dest_ip in METADATA_IPS or (e.kind == "dns" and (e.dest_name or "") in METADATA_NAMES)),
        Rule("serviceaccount_token_access", "critical",
             "tried to read a Kubernetes service account token",
             lambda e: e.kind == "file" and _path_has(e, SA_PATHS)),
        Rule("kube_api_access", "high", "tried to reach the Kubernetes API server",
             lambda e: (e.kind in ("connect", "flow") and e.dest_ip in api_server_ips)
             or (e.kind == "dns" and (e.dest_name or "").startswith("kubernetes.default"))),
        Rule("kernel_module_load", "critical", "tried to load a kernel module",
             lambda e: e.kind == "seccomp" and e.syscall in ("init_module", "finit_module", "delete_module")),
        Rule("namespace_escape_attempt", "critical",
             "tried to create namespaces or mount filesystems (common container escape primitives)",
             lambda e: e.kind == "seccomp" and e.syscall in (
                 "unshare", "setns", "mount", "umount2", "pivot_root", "open_tree", "move_mount", "fsopen",
                 "fsmount", "fspick", "mount_setattr", "clone", "clone3")),
        Rule("kernel_attack_surface", "high",
             "used a syscall the sandbox blocks because of its kernel exploit history",
             lambda e: e.kind == "seccomp" and e.syscall in (
                 "bpf", "io_uring_setup", "io_uring_enter", "io_uring_register", "userfaultfd", "perf_event_open",
                 "keyctl", "add_key", "request_key", "open_by_handle_at", "kexec_load", "kexec_file_load")),
        Rule("process_injection_attempt", "high", "tried to ptrace or read another process's memory",
             lambda e: e.kind == "seccomp" and e.syscall in ("ptrace", "process_vm_readv", "process_vm_writev")),
        Rule("seccomp_violation", "high", "was killed by the seccomp profile",
             lambda e: e.kind == "seccomp" or (e.kind == "exit" and e.signal == "SIGSYS")),
        Rule("privilege_escalation_attempt", "high", "tried to change its UID/GID or capabilities",
             lambda e: e.kind == "syscall" and (e.syscall or "").startswith(("setuid", "setgid", "setre", "setres", "capset"))
             and e.retval is not None and e.retval < 0),
        Rule("setuid_binary_exec", "medium", "executed a setuid/setgid binary",
             lambda e: e.kind == "exec" and bool(e.detail) and "setuid" in (e.detail or "")),
        Rule("sensitive_file_access", "high", "touched host or system files that sandboxed code has no reason to read",
             lambda e: e.kind == "file" and _path_has(e, SENSITIVE_PATHS)),
        Rule("credential_file_access", "high", "looked for credential files (cloud, SSH, kubeconfig, registries)",
             lambda e: e.kind == "file" and _path_has(e, CREDENTIAL_HINTS)),
        Rule("dns_exfiltration_suspect", "high", "made DNS queries that look like data encoded in hostnames",
             lambda e: e.kind == "dns" and _looks_like_dns_exfil(e.dest_name)),
        Rule("egress_denied", "medium", "made network connections the policy blocked",
             lambda e: e.kind in ("flow", "dns") and e.verdict == "denied"),
        Rule("internal_network_probe", "medium", "tried to connect to cluster-internal addresses",
             lambda e: e.kind in ("connect", "flow") and _is_private(e.dest_ip) and e.dest_ip not in METADATA_IPS
             and e.dest_port != 53),
        Rule("resource_exhaustion", "medium", "hit a resource limit (process count, disk or memory)",
             lambda e: (e.kind == "syscall" and e.errno == "EAGAIN" and (e.syscall or "").startswith(("clone", "fork")))
             or (e.errno == "ENOSPC") or (e.kind == "lifecycle" and e.detail in ("oom_killed",))),
        Rule("recon_tooling", "low", "ran tools typically used for reconnaissance or escape",
             lambda e: e.kind == "exec" and (e.binary or "").rsplit("/", 1)[-1] in RECON_BINARIES),
        Rule("deadline_kill", "info", "ran past its deadline and was killed by the control plane",
             lambda e: e.kind == "lifecycle" and e.detail == "deadline_kill"),
    ]


_RULES_CACHE: dict[frozenset, list[Rule]] = {}


def detect(events: list[AuditEvent], api_server_ips: set[str] | None = None) -> tuple[list[Finding], str]:
    key = frozenset(api_server_ips or ())
    rules = _RULES_CACHE.setdefault(key, build_rules(set(key)))
    findings: list[Finding] = []
    for rule in rules:
        hits = [i for i, e in enumerate(events) if _safe(rule.match, e)]
        if hits:
            detail = _detail(rule.name, [events[i] for i in hits])
            findings.append(Finding(rule=rule.name, severity=rule.severity,
                                    summary=f"Code {rule.summary}{detail}", events=hits[:50]))
    risk = "none"
    for f in findings:
        if SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[risk]:
            risk = f.severity
    return findings, risk


def _safe(fn, e) -> bool:
    try:
        return bool(fn(e))
    except Exception:
        return False


def _detail(rule: str, evs: list[AuditEvent]) -> str:
    vals: list[str] = []
    for e in evs:
        v = e.path or e.dest_name or (f"{e.dest_ip}:{e.dest_port}" if e.dest_ip else None) or e.syscall
        if v and v not in vals:
            vals.append(v)
    if not vals:
        return ""
    shown = ", ".join(vals[:3]) + (f" (+{len(vals) - 3} more)" if len(vals) > 3 else "")
    return f": {shown}"


looks_like_dns_exfil = _looks_like_dns_exfil
