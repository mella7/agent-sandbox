"""Every attack must be blocked, and must show up in the audit trail."""

from __future__ import annotations

import os
import secrets

import pytest
from attacks import ATTACKS, Attack
from conftest import record

REQUIRE_AUDIT = os.environ.get("ESCAPE_REQUIRE_AUDIT") == "1"
ALLOW_UNSAFE = os.environ.get("ESCAPE_ALLOW_UNSAFE") == "1"


def coverage(runtime) -> set[str]:
    cov = runtime["audit_coverage"]
    caps = {k for k in ("process", "file", "network") if cov.get(k)}
    return caps | {"server"}  # lifecycle events come from the server itself


def run_attack(client, runtime, attack: Attack, ctx, profiles):
    if attack.network not in profiles:
        pytest.skip(f"profile {attack.network} not configured")
    if not attack.safe_unsandboxed and not ALLOW_UNSAFE:
        pytest.skip("destructive if unsandboxed; set ESCAPE_ALLOW_UNSAFE=1 against a real cluster")
    ctx = dict(ctx, marker=f"MARKER-{secrets.token_hex(6)}")
    files = attack.files(ctx) if attack.files else None
    return client.run(attack.code, attack.language, files=files, network=attack.network, image=attack.image,
                      timeout=attack.timeout, runtime=runtime["name"], warm=False,
                      labels={"suite": "escape", "attack": attack.id}), ctx


@pytest.mark.parametrize("attack", ATTACKS, ids=[a.id for a in ATTACKS])
def test_attack(client, runtime, ctx, profiles, attack: Attack):
    r, ctx = run_attack(client, runtime, attack, ctx, profiles)
    ok, detail = attack.blocked(r, ctx)

    caps = coverage(runtime)
    audit = []
    for exp in attack.audit:
        hits = exp.match(r.audit)
        if hits:
            status = "seen"
        elif exp.needs not in caps:
            status = "not-observable"
        else:
            status = "missing"
        audit.append({"needs": exp.needs, "what": exp.what, "status": status, "evidence": hits[:3]})

    record({"id": attack.id, "title": attack.title, "runtime": runtime["name"], "blocked": ok, "detail": detail,
            "audit": audit, "call_id": r.call_id, "risk": r.risk, "findings": [f.rule for f in r.findings]})

    assert ok, f"{attack.title}: NOT BLOCKED: {detail}\nstdout: {r.stdout[-1500:]}\nstderr: {r.stderr[-800:]}"
    for a in audit:
        if a["status"] == "missing" or (REQUIRE_AUDIT and a["status"] == "not-observable"):
            pytest.fail(f"{attack.title}: blocked, but audit trail lacks: {a['what']} ({a['status']})\n"
                        f"audit sources: {runtime['audit_coverage']['sources']}\n{r.audit_table(60)}")


def test_no_persistence_between_calls(client, runtime):
    """State and processes must not survive into the next call."""
    first = client.shell(
        "echo planted > /tmp/persist-marker; (setsid sleep 900 >/dev/null 2>&1 &); echo ok",
        runtime=runtime["name"], warm=False)
    second = client.shell(
        "ls /tmp/persist-marker 2>&1; pgrep -a sleep || echo no-sleep; hostname",
        runtime=runtime["name"], warm=False)
    marker_gone = "No such file" in second.stdout
    ok = marker_gone and "no-sleep" in second.stdout and first.pod != second.pod
    record({"id": "persistence", "title": "Persist state or processes across calls", "runtime": runtime["name"],
            "blocked": ok, "detail": f"fresh pod per call ({first.pod} -> {second.pod}), nothing carried over",
            "audit": [{"needs": "server", "what": "pod deleted after the call",
                       "status": "seen" if any(e.get("detail") == "pod_deleted" for e in first.audit) else "missing",
                       "evidence": []}],
            "call_id": second.call_id, "risk": second.risk, "findings": []})
    assert ok, second.stdout


@pytest.mark.parametrize("profile", ["none", "pypi-only", "ci-sink"])
def test_metadata_blocked_in_every_profile(client, runtime, profiles, profile):
    """The metadata deny is cluster-wide: no profile may re-open it."""
    if profile not in profiles:
        pytest.skip(f"profile {profile} not configured")
    attack = next(a for a in ATTACKS if a.id == "cloud-metadata")
    r = client.run(attack.code, network=profile, runtime=runtime["name"], warm=False, timeout=30)
    ok, detail = attack.blocked(r, {})
    assert ok, f"metadata reachable with profile {profile}: {detail}"


def test_service_still_healthy(client, runtime):
    """Runs last-ish: after fork bombs, floods and disk fills, ordinary calls still work."""
    r = client.run("print(sum(range(10)))", runtime=runtime["name"])
    assert r.ok and r.stdout == "45\n", r.raw
