"""Run the chart's ValidatingAdmissionPolicy CEL rules against the pods the server builds.

Catches drift between podspec.py and the admission policy: a pod the server
builds must pass, and every weakening of it must be refused.

Needs the rendered chart: `helm template deploy/helm/agent-sandbox > rendered.yaml`
and AGENT_SANDBOX_RENDERED=rendered.yaml. Skipped otherwise.
"""

import copy
import os

import pytest
import yaml

celpy = pytest.importorskip("celpy")

from agent_sandbox.config import Config, ImageConfig, NetworkProfile, RuntimeConfig  # noqa: E402
from agent_sandbox.podspec import build_pod  # noqa: E402

RENDERED = os.environ.get("AGENT_SANDBOX_RENDERED")
pytestmark = pytest.mark.skipif(not RENDERED or not os.path.exists(RENDERED or ""), reason="no rendered chart")


def load_policy():
    docs = [d for d in yaml.safe_load_all(open(RENDERED)) if d]
    return next(d for d in docs if d["kind"] == "ValidatingAdmissionPolicy")["spec"]


def chart_config() -> Config:
    """Server config the chart would generate (default values)."""
    docs = [d for d in yaml.safe_load_all(open(RENDERED)) if d]
    cm = next(d for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "agent-sandbox-config")
    return Config.model_validate(yaml.safe_load(cm["data"]["config.yaml"]))


def evaluate(spec: dict, pod: dict, operation="CREATE", old=None) -> list[str]:
    env = celpy.Environment()
    act = {"object": celpy.json_to_cel(pod), "oldObject": celpy.json_to_cel(old or pod),
           "request": celpy.json_to_cel({"operation": operation})}
    variables = {}
    for v in spec.get("variables", []):
        prog = env.program(env.compile(v["expression"]))
        variables[v["name"]] = prog.evaluate({**act, "variables": celpy.json_to_cel(variables)})
    act["variables"] = celpy.json_to_cel({}) if not variables else variables
    failures = []
    for rule in spec["validations"]:
        prog = env.program(env.compile(rule["expression"]))
        try:
            ok = prog.evaluate({**act, "variables": celpy.celtypes.MapType(
                {celpy.celtypes.StringType(k): v for k, v in variables.items()})})
        except Exception as e:  # CEL runtime error -> the API server denies (failurePolicy: Fail)
            ok = False
            rule = {**rule, "message": f"{rule.get('message', rule['expression'])} [error: {e}]"}
        if not bool(ok) or isinstance(ok, celpy.CELEvalError):
            failures.append(rule.get("message", rule["expression"]))
    return failures


def server_pod(runtime="gvisor", profile="none"):
    cfg = chart_config()
    return build_pod(cfg, name="sbx-x", runtime=cfg.runtime(runtime), profile=cfg.profile(profile),
                     image=cfg.images["default"], call_id="x", deadline_seconds=400)


@pytest.mark.parametrize("runtime", ["gvisor", "runc"])
@pytest.mark.parametrize("profile", ["none", "pypi-only"])
def test_server_pods_are_admitted(runtime, profile):
    assert evaluate(load_policy(), server_pod(runtime, profile)) == []


def weaken(fn):
    p = server_pod()
    fn(p)
    return p


WEAKENINGS = {
    "token mounted": lambda p: p["spec"].update(automountServiceAccountToken=True),
    "service links": lambda p: p["spec"].update(enableServiceLinks=True),
    "host network": lambda p: p["spec"].update(hostNetwork=True),
    "writable root": lambda p: p["spec"]["containers"][0]["securityContext"].update(readOnlyRootFilesystem=False),
    "escalation": lambda p: p["spec"]["containers"][0]["securityContext"].update(allowPrivilegeEscalation=True),
    "privileged": lambda p: p["spec"]["containers"][0]["securityContext"].update(privileged=True),
    "cap add": lambda p: p["spec"]["containers"][0]["securityContext"]["capabilities"].update(add=["NET_ADMIN"]),
    "hostPath": lambda p: p["spec"]["volumes"].append({"name": "h", "hostPath": {"path": "/"}}),
    "other image": lambda p: p["spec"]["containers"][0].update(image="alpine:latest"),
    "unknown runtime": lambda p: p["spec"].update(runtimeClassName="runc-unsafe"),
    "no deadline": lambda p: p["spec"].pop("activeDeadlineSeconds"),
    "huge deadline": lambda p: p["spec"].update(activeDeadlineSeconds=10**7),
    "no limits": lambda p: p["spec"]["containers"][0]["resources"].pop("limits"),
    "sidecar": lambda p: p["spec"]["containers"].append(copy.deepcopy(p["spec"]["containers"][0])),
    "init container": lambda p: p["spec"].update(initContainers=[{"name": "i", "image": "x"}]),
    "unknown profile": lambda p: p["metadata"]["labels"].update({"agent-sandbox.dev/net-profile": "open"}),
    "not managed": lambda p: p["metadata"]["labels"].pop("app.kubernetes.io/managed-by"),
    "other SA": lambda p: p["spec"].update(serviceAccountName="default"),
    "no seccomp": lambda p: p["spec"]["securityContext"].pop("seccompProfile"),
    "ports": lambda p: p["spec"]["containers"][0].update(ports=[{"containerPort": 80}]),
}


@pytest.mark.parametrize("name", sorted(WEAKENINGS))
def test_weakened_pods_are_refused(name):
    assert evaluate(load_policy(), weaken(WEAKENINGS[name])), f"policy admitted a pod with: {name}"


def test_profile_label_is_immutable():
    old = server_pod()
    new = copy.deepcopy(old)
    new["metadata"]["labels"]["agent-sandbox.dev/net-profile"] = "pypi-only"
    assert evaluate(load_policy(), new, operation="UPDATE", old=old)
    # a warm-pool claim only changes state/call-id and must pass
    claim = copy.deepcopy(old)
    claim["metadata"]["labels"].update({"agent-sandbox.dev/state": "claimed", "agent-sandbox.dev/call-id": "y"})
    assert evaluate(load_policy(), claim, operation="UPDATE", old=old) == []


def test_config_types_roundtrip():
    # keep the imports above used even when the CEL suite is skipped elsewhere
    assert ImageConfig(image="x").languages and RuntimeConfig(name="r") and NetworkProfile(name="n")
