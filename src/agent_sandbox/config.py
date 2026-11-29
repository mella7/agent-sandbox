"""Service configuration.

Loaded from the YAML file named by AGENT_SANDBOX_CONFIG (the Helm chart mounts
it from a ConfigMap). Every field has a default that matches the chart's
values.yaml, so an empty file gives the same behaviour as a default install.
"""

from __future__ import annotations

import os
from typing import Literal

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

# Which kinds of activity each audit source can see. Tetragon and Falco watch
# syscalls, Hubble watches packets at the pod's network interface.
SOURCE_CAPABILITIES: dict[str, set[str]] = {
    "tetragon": {"process", "file", "network"},
    "falco": {"process", "file", "network"},
    "hubble": {"network"},
    "runner": set(),
    "server": set(),
}

LANGUAGES = {"python", "bash", "shell", "sh", "node"}


class ImageConfig(BaseModel):
    image: str
    languages: list[str] = ["python", "bash", "shell", "sh"]
    pull_policy: Literal["Always", "IfNotPresent", "Never"] = "IfNotPresent"


class RuntimeConfig(BaseModel):
    name: str
    # None means "no runtimeClassName", i.e. the node's default handler (runc).
    runtime_class: str | None = None
    # Audit sources that can observe pods on this runtime. With runc the host
    # kernel runs the syscalls, so Tetragon sees everything. With gVisor the
    # Sentry handles them in user space, and with Kata a guest kernel does, so
    # host eBPF only sees the sandbox's own machinery.
    audit_sources: list[str] = ["tetragon", "hubble"]
    seccomp: Literal["localhost", "runtime-default"] = "localhost"
    host_users: bool = True
    node_selector: dict[str, str] = {}
    tolerations: list[dict] = []
    description: str = ""

    @property
    def audit_capabilities(self) -> set[str]:
        caps: set[str] = set()
        for s in self.audit_sources:
            caps |= SOURCE_CAPABILITIES.get(s, set())
        return caps


class NetworkProfile(BaseModel):
    name: str
    description: str = ""
    # Whether pods on this profile get cluster DNS. "none" uses a resolv.conf
    # that points at 127.0.0.1 so no query ever leaves the pod.
    dns: bool = True
    allowed_fqdns: list[str] = []


class PoolConfig(BaseModel):
    runtime: str
    network_profile: str = "none"
    image: str = "default"
    size: int = Field(2, ge=0, le=200)
    max_idle_seconds: int = Field(900, ge=30)

    @property
    def key(self) -> str:
        return f"{self.runtime}.{self.network_profile}.{self.image}"


class Limits(BaseModel):
    cpu: str = "1"
    memory: str = "512Mi"
    tmp_size: str = "64Mi"
    tmp_medium: Literal["Memory", "disk"] = "Memory"
    default_timeout_seconds: float = 30
    max_timeout_seconds: float = 300
    max_procs: int = 128
    max_open_files: int = 1024
    max_output_bytes: int = 1 << 20
    max_output_files: int = 64
    max_output_files_bytes: int = 8 << 20
    max_input_files: int = 64
    max_request_bytes: int = 8 << 20
    max_concurrency: int = 16
    # The server kills the pod this long after the requested timeout, whatever
    # the in-pod runner says. This is the deadline that actually holds.
    kill_grace_seconds: float = 5


class TetragonConfig(BaseModel):
    enabled: bool = True
    namespace: str = "tetragon"
    pod_selector: str = "app.kubernetes.io/name=tetragon"
    container: str = "export-stdout"


class HubbleConfig(BaseModel):
    enabled: bool = True
    server: str = "hubble-relay.kube-system.svc.cluster.local:80"
    binary: str = "hubble"


class FalcoConfig(BaseModel):
    enabled: bool = False
    # Shared secret Falco must present in the webhook URL (?token=...).
    token_env: str = "AGENT_SANDBOX_FALCO_TOKEN"


class AuditConfig(BaseModel):
    tetragon: TetragonConfig = TetragonConfig()
    hubble: HubbleConfig = HubbleConfig()
    falco: FalcoConfig = FalcoConfig()
    settle_seconds: float = 2.0
    max_events_per_call: int = 2000
    # Paths under these prefixes are routine reads (interpreter, libraries)
    # and are dropped from the trail to keep it readable. Anything else that
    # is opened outside /tmp is kept.
    file_noise_prefixes: list[str] = [
        "/usr/lib/", "/usr/local/lib/", "/lib/", "/lib64/", "/usr/share/zoneinfo/",
        "/etc/ld.so.cache", "/etc/localtime", "/dev/null", "/dev/urandom", "/proc/self/",
        "/usr/bin/", "/usr/local/bin/", "/bin/", "/opt/agent-sandbox/", "/tmp/",
    ]


class Config(BaseModel):
    backend: Literal["kubernetes", "local"] = "kubernetes"
    sandbox_namespace: str = "agent-sandbox-pods"
    runner_service_account: str = "agent-sandbox-runner"
    runner_path: str = "/opt/agent-sandbox/runner.py"
    images: dict[str, ImageConfig] = {
        "default": ImageConfig(image="ghcr.io/mella7/agent-sandbox-runtime:0.1.0"),
    }
    runtimes: list[RuntimeConfig] = [
        RuntimeConfig(name="runc", runtime_class=None, audit_sources=["tetragon", "hubble"]),
        RuntimeConfig(name="gvisor", runtime_class="gvisor", audit_sources=["hubble"]),
    ]
    default_runtime: str = "gvisor"
    network_profiles: list[NetworkProfile] = [
        NetworkProfile(name="none", description="No network at all, including DNS", dns=False),
        NetworkProfile(
            name="pypi-only",
            description="HTTPS to pypi.org and files.pythonhosted.org",
            allowed_fqdns=["pypi.org", "files.pythonhosted.org"],
        ),
    ]
    default_network_profile: str = "none"
    pools: list[PoolConfig] = []
    limits: Limits = Limits()
    audit: AuditConfig = AuditConfig()
    uid_range: tuple[int, int] = (100_000, 1_999_999)
    pod_startup_timeout_seconds: float = 90
    janitor_interval_seconds: float = 30
    api_keys_file: str | None = "/etc/agent-sandbox/api-keys"
    auth_disabled: bool = False
    log_code: bool = False
    recent_calls: int = 500
    http_port: int = 8080
    grpc_port: int = 9090
    sandbox_node_selector: dict[str, str] = {}
    sandbox_tolerations: list[dict] = []

    @field_validator("uid_range")
    @classmethod
    def _uid_range(cls, v: tuple[int, int]) -> tuple[int, int]:
        lo, hi = v
        if lo < 1000 or hi <= lo:
            raise ValueError("uid_range must be above 1000 and non-empty")
        return v

    @model_validator(mode="after")
    def _check_refs(self) -> Config:
        names = {r.name for r in self.runtimes}
        profiles = {p.name for p in self.network_profiles}
        if self.default_runtime not in names:
            raise ValueError(f"default_runtime {self.default_runtime!r} is not in runtimes")
        if self.default_network_profile not in profiles:
            raise ValueError(f"default_network_profile {self.default_network_profile!r} is not defined")
        for p in self.pools:
            if p.runtime not in names:
                raise ValueError(f"pool {p.key}: unknown runtime")
            if p.network_profile not in profiles:
                raise ValueError(f"pool {p.key}: unknown network profile")
            if p.image not in self.images:
                raise ValueError(f"pool {p.key}: unknown image")
        for key, img in self.images.items():
            bad = set(img.languages) - LANGUAGES
            if bad:
                raise ValueError(f"image {key}: unsupported languages {sorted(bad)}")
        return self

    def runtime(self, name: str | None) -> RuntimeConfig:
        name = name or self.default_runtime
        for r in self.runtimes:
            if r.name == name:
                return r
        raise KeyError(name)

    def profile(self, name: str | None) -> NetworkProfile:
        name = name or self.default_network_profile
        for p in self.network_profiles:
            if p.name == name:
                return p
        raise KeyError(name)


def load_config(path: str | None = None) -> Config:
    path = path or os.environ.get("AGENT_SANDBOX_CONFIG")
    data: dict = {}
    if path and os.path.exists(path):
        with open(path) as f:
            data = yaml.safe_load(f) or {}
    if os.environ.get("AGENT_SANDBOX_BACKEND"):
        data["backend"] = os.environ["AGENT_SANDBOX_BACKEND"]
    if os.environ.get("AGENT_SANDBOX_AUTH_DISABLED") == "1":
        data["auth_disabled"] = True
    return Config.model_validate(data)
