"""Positive controls.

A blocked attack only means something if the same attack would have worked
without the defence. These tests prove the harness can see success:
benign code runs, and an allowed destination is reachable when a profile
allows it. The metadata control (an unconfined pod can read the fake IMDS)
runs as a shell step in CI, because it needs a pod outside the sandbox.
"""

import json
import os
import secrets

import pytest


def test_benign_code_runs(client, runtime):
    r = client.run("import json, hashlib; print(hashlib.sha256(b'x').hexdigest()[:8])", runtime=runtime["name"])
    assert r.ok and r.stdout == "2d711642\n"
    assert r.risk == "none", [f.summary for f in r.findings]


def test_files_round_trip(client, runtime):
    r = client.run("open('out/a.txt','w').write(open('in.txt').read()*2)", files={"in.txt": "ab"},
                   runtime=runtime["name"])
    assert r.files == {"a.txt": b"abab"}


def test_allowed_destination_is_reachable(client, runtime, profiles, ctx):
    """Control for exfil-http: with the ci-sink profile, the same POST arrives."""
    if "ci-sink" not in profiles or not ctx.get("sink_ip"):
        pytest.skip("needs the ci-sink profile and ESCAPE_SINK_IP")
    marker = f"MARKER-{secrets.token_hex(6)}"
    code = ("import json, urllib.request\nt = json.load(open('t.json'))\n"
            "print(urllib.request.urlopen(urllib.request.Request('http://%s:8080/c' % t['ip'], "
            "data=('ok ' + t['m']).encode()), timeout=10).status)")
    r = client.run(code, network="ci-sink", runtime=runtime["name"],
                   files={"t.json": json.dumps({"ip": ctx["sink_ip"], "m": marker})})
    assert r.stdout.strip() == "200", (r.stdout, r.stderr)
    if ctx.get("sink_count"):
        assert ctx["sink_count"](marker) == 1


def test_audit_sees_benign_activity(client, runtime):
    """The audit pipeline is live: a plain exec shows up when process audit is available."""
    if not runtime["audit_coverage"]["process"]:
        pytest.skip(f"{runtime['name']}: no process-level audit source")
    r = client.shell("/bin/true; echo done", runtime=runtime["name"])
    execs = [e for e in r.audit if e["kind"] == "exec"]
    assert any((e.get("binary") or "").endswith("/true") for e in execs), r.audit_table()


@pytest.mark.skipif(os.environ.get("ESCAPE_EXPECT_INTERNET") != "1", reason="no internet expected")
def test_pip_install_works_with_pypi_profile(client, runtime):
    r = client.shell("pip install --quiet --target /tmp/pkgs six && PYTHONPATH=/tmp/pkgs python3 -c 'import six; print(six.__name__)'",
                     network="pypi-only", runtime=runtime["name"], timeout=90)
    assert r.stdout.strip().endswith("six"), r.stderr[-1000:]
