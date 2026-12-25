"""Checks on the rendered Helm chart (set AGENT_SANDBOX_RENDERED to a
`helm template` output). The server must accept the config the chart writes,
and the v2 pieces must be wired: receipts key mounted where the config says."""

import os

import pytest
import yaml

from agent_sandbox.config import Config

RENDERED = os.environ.get("AGENT_SANDBOX_RENDERED")
pytestmark = pytest.mark.skipif(not RENDERED, reason="no rendered chart")


@pytest.fixture(scope="module")
def docs():
    with open(RENDERED) as f:
        return [d for d in yaml.safe_load_all(f) if d]


def find(docs, kind, name):
    for d in docs:
        if d["kind"] == kind and d["metadata"]["name"] == name:
            return d
    raise AssertionError(f"{kind}/{name} not rendered")


def test_server_accepts_the_chart_config(docs):
    cm = find(docs, "ConfigMap", "agent-sandbox-config")
    raw = yaml.safe_load(cm["data"]["config.yaml"])
    cfg = Config(**raw)
    assert cfg.backend == "kubernetes"
    assert cfg.quarantine.on == "high", "the 'on' key must survive YAML (unquoted it parses as true)"
    assert cfg.sessions.enabled and cfg.receipts.enabled


def test_receipt_key_is_mounted_where_the_config_points(docs):
    cfg = yaml.safe_load(find(docs, "ConfigMap", "agent-sandbox-config")["data"]["config.yaml"])
    key_file = cfg["receipts"]["key_file"]
    secret = find(docs, "Secret", "agent-sandbox-receipts")
    assert secret["metadata"]["annotations"]["helm.sh/resource-policy"] == "keep"
    (key_name,) = secret["data"]
    pod = find(docs, "Deployment", "agent-sandbox")["spec"]["template"]["spec"]
    vol = next(v for v in pod["volumes"] if v["name"] == "receipts")
    mount = next(m for m in pod["containers"][0]["volumeMounts"] if m["name"] == "receipts")
    assert vol["secret"]["secretName"] == "agent-sandbox-receipts"
    assert key_file == f"{mount['mountPath']}/{key_name}"


def test_generated_seed_loads_as_a_signing_key(docs, tmp_path):
    import base64

    from agent_sandbox.receipts import Signer
    secret = find(docs, "Secret", "agent-sandbox-receipts")
    (value,) = secret["data"].values()
    f = tmp_path / "seed"
    f.write_bytes(base64.b64decode(value))  # Secret data is base64 of the file content
    s = Signer(str(f))
    assert not s.ephemeral and len(s.key_id) == 16
