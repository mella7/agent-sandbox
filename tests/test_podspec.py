"""The pod builder is the security boundary's blueprint. Pin every property."""

import pytest

from agent_sandbox.config import Config, ImageConfig, Limits, NetworkProfile, RuntimeConfig
from agent_sandbox.podspec import build_pod, parse_quantity


def pod(**kw):
    cfg = kw.pop("cfg", Config())
    runtime = kw.pop("runtime", cfg.runtime("gvisor"))
    profile = kw.pop("profile", cfg.profile("none"))
    return build_pod(cfg, name="sbx-test", runtime=runtime, profile=profile, image=cfg.images["default"],
                     call_id="abc123", deadline_seconds=120, **kw)


def test_no_credentials_or_cluster_info_reach_the_pod():
    spec = pod()["spec"]
    assert spec["automountServiceAccountToken"] is False
    assert spec["enableServiceLinks"] is False
    assert spec["serviceAccountName"] == "agent-sandbox-runner"
    for k in ("hostNetwork", "hostPID", "hostIPC", "shareProcessNamespace"):
        assert spec[k] is False
    env = {e["name"] for e in spec["containers"][0]["env"]}
    assert env <= {"HOME", "TMPDIR"}


def test_container_hardening():
    c = pod()["spec"]["containers"][0]
    sc = c["securityContext"]
    assert sc["allowPrivilegeEscalation"] is False
    assert sc["privileged"] is False
    assert sc["readOnlyRootFilesystem"] is True
    assert sc["runAsNonRoot"] is True and sc["runAsUser"] >= 100_000
    assert sc["capabilities"] == {"drop": ["ALL"]}
    assert sc["seccompProfile"] == {"type": "Localhost", "localhostProfile": "agent-sandbox/profile.json"}
    assert "ports" not in c
    assert [m["mountPath"] for m in c["volumeMounts"]] == ["/tmp"]


def test_lifetime_and_resources():
    p = pod()
    spec = p["spec"]
    assert spec["restartPolicy"] == "Never"
    assert spec["activeDeadlineSeconds"] == 120
    assert spec["terminationGracePeriodSeconds"] == 0
    res = spec["containers"][0]["resources"]
    assert res["limits"]["cpu"] == res["requests"]["cpu"]  # Guaranteed QoS
    # memory-backed /tmp is charged to the memory cgroup: limit = 512Mi + 64Mi
    assert res["limits"]["memory"] == "576Mi"
    vol = spec["volumes"][0]["emptyDir"]
    assert vol == {"sizeLimit": "64Mi", "medium": "Memory"}


def test_disk_backed_tmp_uses_ephemeral_storage():
    cfg = Config(limits=Limits(tmp_medium="disk"))
    p = pod(cfg=cfg)
    c = p["spec"]["containers"][0]
    assert "medium" not in p["spec"]["volumes"][0]["emptyDir"]
    assert c["resources"]["limits"]["memory"] == "512Mi"
    assert c["resources"]["limits"]["ephemeral-storage"] == "128Mi"


def test_runtime_class_and_runc():
    cfg = Config()
    assert pod(runtime=cfg.runtime("gvisor"))["spec"]["runtimeClassName"] == "gvisor"
    assert "runtimeClassName" not in pod(runtime=cfg.runtime("runc"))["spec"]


def test_unique_uid_per_pod():
    uids = {pod()["spec"]["securityContext"]["runAsUser"] for _ in range(50)}
    assert len(uids) > 45


def test_none_profile_has_no_resolver():
    spec = pod()["spec"]
    assert spec["dnsPolicy"] == "None"
    assert spec["dnsConfig"]["nameservers"] == ["127.0.0.1"]


def test_dns_profile_uses_ndots_1():
    cfg = Config()
    spec = pod(profile=cfg.profile("pypi-only"))["spec"]
    assert "dnsPolicy" not in spec
    assert spec["dnsConfig"]["options"] == [{"name": "ndots", "value": "1"}]


def test_labels_drive_policy_selection():
    labels = pod()["metadata"]["labels"]
    assert labels["app.kubernetes.io/managed-by"] == "agent-sandbox"
    assert labels["agent-sandbox.dev/net-profile"] == "none"
    assert labels["agent-sandbox.dev/call-id"] == "abc123"
    assert labels["agent-sandbox.dev/state"] == "claimed"


def test_warm_pod_labels():
    cfg = Config()
    p = build_pod(cfg, name="w", runtime=cfg.runtime("gvisor"), profile=cfg.profile("none"),
                  image=cfg.images["default"], call_id=None, deadline_seconds=900, pool_key="gvisor.none.default")
    assert p["metadata"]["labels"]["agent-sandbox.dev/state"] == "warm"
    assert p["metadata"]["labels"]["agent-sandbox.dev/pool"] == "gvisor.none.default"


def test_user_namespaces_option():
    rt = RuntimeConfig(name="runc-userns", host_users=False)
    assert pod(runtime=rt)["spec"]["hostUsers"] is False


def test_runtime_default_seccomp_option():
    rt = RuntimeConfig(name="x", seccomp="runtime-default")
    assert pod(runtime=rt)["spec"]["securityContext"]["seccompProfile"] == {"type": "RuntimeDefault"}


@pytest.mark.parametrize("q,n", [("64Mi", 64 << 20), ("1Gi", 1 << 30), ("100", 100), ("2G", 2 * 10**9)])
def test_parse_quantity(q, n):
    assert parse_quantity(q) == n


def test_config_rejects_dangling_refs():
    with pytest.raises(ValueError):
        Config(default_runtime="nope")
    with pytest.raises(ValueError):
        Config(pools=[{"runtime": "gvisor", "network_profile": "missing"}])
    with pytest.raises(ValueError):
        Config(images={"default": ImageConfig(image="x", languages=["cobol"])})
    with pytest.raises(ValueError):
        Config(uid_range=(0, 10))
    assert NetworkProfile(name="x").dns is True
