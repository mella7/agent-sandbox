"""Builds the sandbox pod manifest.

This is the one place that decides what a sandbox pod looks like, so it is
kept as a pure function and covered by tests/test_podspec.py. The cluster
re-checks the same invariants at admission time (Pod Security "restricted"
plus the ValidatingAdmissionPolicy in the Helm chart), so a bug here produces
a rejected pod rather than a weak one.
"""

from __future__ import annotations

import re
import secrets

from .config import Config, ImageConfig, NetworkProfile, RuntimeConfig

MANAGED_BY = "agent-sandbox"
LABEL_MANAGED = "app.kubernetes.io/managed-by"
LABEL_CALL = "agent-sandbox.dev/call-id"
LABEL_PROFILE = "agent-sandbox.dev/net-profile"
LABEL_RUNTIME = "agent-sandbox.dev/runtime"
LABEL_STATE = "agent-sandbox.dev/state"  # warm | claimed
LABEL_POOL = "agent-sandbox.dev/pool"
LABEL_SESSION = "agent-sandbox.dev/session-id"
CONTAINER = "sandbox"
SECCOMP_LOCALHOST_PROFILE = "agent-sandbox/profile.json"

_UNITS = {"Ki": 1 << 10, "Mi": 1 << 20, "Gi": 1 << 30, "K": 10**3, "M": 10**6, "G": 10**9}


def parse_quantity(q: str) -> int:
    m = re.fullmatch(r"(\d+)([KMG]i?)?", q.strip())
    if not m:
        raise ValueError(f"unsupported quantity {q!r}")
    return int(m.group(1)) * _UNITS.get(m.group(2) or "", 1)


def format_mi(n: int) -> str:
    return f"{(n + (1 << 20) - 1) >> 20}Mi"


def pool_label(key: str) -> str:
    return re.sub(r"[^a-zA-Z0-9.-]", "-", key)[:63].strip(".-")


def build_pod(
    cfg: Config,
    *,
    name: str,
    runtime: RuntimeConfig,
    profile: NetworkProfile,
    image: ImageConfig,
    call_id: str | None,
    deadline_seconds: int,
    pool_key: str | None = None,
    uid: int | None = None,
    session_id: str | None = None,
) -> dict:
    lim = cfg.limits
    uid = uid if uid is not None else secrets.randbelow(cfg.uid_range[1] - cfg.uid_range[0]) + cfg.uid_range[0]

    tmp_bytes = parse_quantity(lim.tmp_size)
    mem_bytes = parse_quantity(lim.memory)
    # A memory-backed emptyDir is charged to the container's memory cgroup,
    # so the limit covers the code's own memory plus a full /tmp.
    mem_limit = format_mi(mem_bytes + tmp_bytes) if lim.tmp_medium == "Memory" else lim.memory

    # No readiness probe on purpose: an exec probe would show up as a process
    # in every audit trail. The pod is usable as soon as the container runs.
    ephemeral = "64Mi" if lim.tmp_medium == "Memory" else format_mi(tmp_bytes + (64 << 20))

    labels = {
        LABEL_MANAGED: MANAGED_BY,
        LABEL_PROFILE: profile.name,
        LABEL_RUNTIME: runtime.name,
        LABEL_STATE: "warm" if pool_key else "claimed",
        LABEL_CALL: call_id or "unassigned",
    }
    if pool_key:
        labels[LABEL_POOL] = pool_label(pool_key)
    if session_id:
        labels[LABEL_STATE] = "session"
        labels[LABEL_SESSION] = session_id

    if runtime.seccomp == "localhost":
        seccomp = {"type": "Localhost", "localhostProfile": SECCOMP_LOCALHOST_PROFILE}
    else:
        seccomp = {"type": "RuntimeDefault"}

    container_sc = {
        "allowPrivilegeEscalation": False,
        "privileged": False,
        "readOnlyRootFilesystem": True,
        "runAsNonRoot": True,
        "runAsUser": uid,
        "runAsGroup": uid,
        "capabilities": {"drop": ["ALL"]},
        "seccompProfile": seccomp,
        "procMount": "Default",
    }

    tmp_volume: dict = {"name": "tmp", "emptyDir": {"sizeLimit": lim.tmp_size}}
    if lim.tmp_medium == "Memory":
        tmp_volume["emptyDir"]["medium"] = "Memory"

    spec: dict = {
        "restartPolicy": "Never",
        "automountServiceAccountToken": False,
        "serviceAccountName": cfg.runner_service_account,
        # Service links put every service's address into the environment.
        # Useless to sandboxed code and a free map of the cluster.
        "enableServiceLinks": False,
        "hostNetwork": False,
        "hostPID": False,
        "hostIPC": False,
        "shareProcessNamespace": False,
        "terminationGracePeriodSeconds": 0,
        "activeDeadlineSeconds": int(deadline_seconds),
        "securityContext": {
            "runAsNonRoot": True,
            "runAsUser": uid,
            "runAsGroup": uid,
            "fsGroup": uid,
            "supplementalGroups": [],
            "seccompProfile": seccomp,
        },
        "containers": [
            {
                "name": CONTAINER,
                "image": image.image,
                "imagePullPolicy": image.pull_policy,
                "command": ["python3", "-I", cfg.runner_path, "idle"],
                "workingDir": "/tmp",
                "env": [
                    {"name": "HOME", "value": "/tmp/home"},
                    {"name": "TMPDIR", "value": "/tmp"},
                ],
                "resources": {
                    "requests": {"cpu": lim.cpu, "memory": mem_limit},
                    "limits": {"cpu": lim.cpu, "memory": mem_limit, "ephemeral-storage": ephemeral},
                },
                "securityContext": container_sc,
                "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}],
                "stdin": False,
                "tty": False,
                "terminationMessagePolicy": "File",
            }
        ],
        "volumes": [tmp_volume],
    }

    if runtime.runtime_class:
        spec["runtimeClassName"] = runtime.runtime_class
    if not runtime.host_users:
        # User namespaces: UID 0 inside maps to an unprivileged host UID.
        spec["hostUsers"] = False
    if not profile.dns:
        spec["dnsPolicy"] = "None"
        spec["dnsConfig"] = {"nameservers": ["127.0.0.1"], "searches": [], "options": [{"name": "ndots", "value": "1"}]}
    else:
        # ndots:1 makes "pypi.org" resolve as-is instead of first walking the
        # cluster search domains, which the DNS policy would refuse.
        spec["dnsConfig"] = {"options": [{"name": "ndots", "value": "1"}]}

    node_selector = {**cfg.sandbox_node_selector, **runtime.node_selector}
    if node_selector:
        spec["nodeSelector"] = node_selector
    tolerations = [*cfg.sandbox_tolerations, *runtime.tolerations]
    if tolerations:
        spec["tolerations"] = tolerations

    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": name,
            "namespace": cfg.sandbox_namespace,
            "labels": labels,
            "annotations": {"agent-sandbox.dev/uid": str(uid)},
        },
        "spec": spec,
    }


def runner_argv(cfg: Config, nbytes: int, sweep: bool = False) -> list[str]:
    argv = ["python3", "-I", cfg.runner_path, "run", "--nbytes", str(nbytes), "--workdir", "/tmp/work"]
    if sweep:
        argv.append("--sweep")
    return argv
