"""Cluster-side guardrails, tested as the agent-sandbox server's own identity.

If the server is compromised, the attacker holds its ServiceAccount. These
tests impersonate that ServiceAccount and try to use it for more than
sandbox pods. Needs kubectl with impersonation rights (cluster-admin in CI).
"""

import copy
import json
import shutil
import subprocess

import pytest

SA = "system:serviceaccount:agent-sandbox-system:agent-sandbox"
NS = "agent-sandbox-pods"

pytestmark = pytest.mark.skipif(shutil.which("kubectl") is None, reason="kubectl not available")


def kubectl(*args, stdin=None, as_sa=True):
    cmd = ["kubectl", *(["--as", SA] if as_sa else []), *args]
    return subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=60)


def good_pod():
    """A pod exactly like the server builds, taken from podspec.py."""
    import sys
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root / "src"))
    from agent_sandbox.config import Config, ImageConfig
    from agent_sandbox.podspec import build_pod
    cfg = Config(images={"default": ImageConfig(image="ghcr.io/mella7/agent-sandbox-runtime:0.2.0", pull_policy="Never")})
    return build_pod(cfg, name="sbx-admission-test", runtime=cfg.runtime("gvisor"), profile=cfg.profile("none"),
                     image=cfg.images["default"], call_id="admission", deadline_seconds=300)


def dry_run(pod):
    return kubectl("create", "--dry-run=server", "-f", "-", "-o", "name", stdin=json.dumps(pod))


def test_server_shaped_pod_is_admitted():
    r = dry_run(good_pod())
    assert r.returncode == 0, r.stderr


@pytest.mark.parametrize("name,mutate", [
    ("privileged", lambda p: p["spec"]["containers"][0]["securityContext"].update(privileged=True)),
    ("hostPath", lambda p: p["spec"]["volumes"].append({"name": "h", "hostPath": {"path": "/"}})),
    ("hostNetwork", lambda p: p["spec"].update(hostNetwork=True)),
    ("token", lambda p: p["spec"].update(automountServiceAccountToken=True)),
    ("other image", lambda p: p["spec"]["containers"][0].update(image="alpine:3")),
    ("writable root", lambda p: p["spec"]["containers"][0]["securityContext"].update(readOnlyRootFilesystem=False)),
    ("added capability", lambda p: p["spec"]["containers"][0]["securityContext"]["capabilities"].update(add=["SYS_ADMIN"])),
    ("unknown runtime", lambda p: p["spec"].update(runtimeClassName="runc-legacy")),
    ("open profile", lambda p: p["metadata"]["labels"].update({"agent-sandbox.dev/net-profile": "internet"})),
])
def test_weakened_pod_is_rejected(name, mutate):
    pod = copy.deepcopy(good_pod())
    mutate(pod)
    r = dry_run(pod)
    assert r.returncode != 0, f"admitted a pod with {name}"


@pytest.mark.parametrize("verb,resource,ns", [
    ("get", "secrets", NS), ("list", "secrets", "agent-sandbox-system"), ("create", "pods", "default"),
    ("create", "pods", "kube-system"), ("delete", "ciliumnetworkpolicies.cilium.io", NS),
    ("update", "pods --subresource=ephemeralcontainers", NS), ("update", "namespaces", None),
    ("create", "rolebindings.rbac.authorization.k8s.io", NS),
])
def test_server_identity_is_scoped(verb, resource, ns):
    args = ["auth", "can-i", verb, *resource.split()] + (["-n", ns] if ns else [])
    r = kubectl(*args)
    assert r.stdout.strip() == "no", f"server SA can {verb} {resource} in {ns}"
