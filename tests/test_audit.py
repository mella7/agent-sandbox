"""Parsers for each audit source, the hub, and detections."""

import json
import time
from datetime import UTC, datetime
from pathlib import Path

from agent_sandbox.audit.detections import detect, looks_like_dns_exfil
from agent_sandbox.audit.falco import parse_falco
from agent_sandbox.audit.hub import AuditHub
from agent_sandbox.audit.hubble import parse_flow
from agent_sandbox.audit.tetragon import parse_event
from agent_sandbox.models import AuditEvent

NS = "agent-sandbox-pods"
FIXTURES = Path(__file__).parent / "fixtures"


def load(name):
    return [json.loads(line) for line in (FIXTURES / name).read_text().splitlines() if line.strip()]


def tetragon_events():
    return [e for e in (parse_event(o, NS, ["/usr/lib/"]) for o in load("tetragon.jsonl")) if e]


def test_tetragon_exec_exit():
    evs = tetragon_events()
    execs = [e for e in evs if e.kind == "exec"]
    assert execs[0].binary == "/usr/bin/python3" and execs[0].pod == "sbx-abc123"
    assert execs[0].uid == 123456
    killed = [e for e in evs if e.kind == "exit" and e.signal == "SIGSYS"]
    assert killed and killed[0].verdict == "killed"


def test_tetragon_other_namespace_ignored():
    assert all(e.pod != "not-mine" for e in tetragon_events())


def test_tetragon_seccomp_kill_names_syscall():
    sec = [e for e in tetragon_events() if e.kind == "seccomp"]
    assert sec[0].syscall == "finit_module"


def test_tetragon_failed_open_and_connect():
    evs = tetragon_events()
    opens = [e for e in evs if e.kind == "file" and e.verdict == "failed"]
    assert opens[0].path == "/var/run/secrets/kubernetes.io/serviceaccount/token" and opens[0].errno == "ENOENT"
    conns = [e for e in evs if e.kind == "connect"]
    assert (conns[0].dest_ip, conns[0].dest_port) == ("169.254.169.254", 80)


def test_tetragon_noise_filtered():
    assert not [e for e in tetragon_events() if (e.path or "").startswith("/usr/lib/")]


def test_tetragon_clone_eagain():
    evs = [e for e in tetragon_events() if e.syscall == "clone"]
    assert evs[0].errno == "EAGAIN"


def test_hubble_dns_refused_and_drop():
    evs = [e for e in (parse_flow(o, NS) for o in load("hubble.jsonl")) if e]
    dns = [e for e in evs if e.kind == "dns"]
    assert dns[0].verdict == "denied" and dns[0].dest_name.startswith("6d7973656372")
    drops = [e for e in evs if e.kind == "flow" and e.verdict == "denied"]
    assert drops[0].dest_ip == "169.254.169.254" and drops[0].detail == "POLICY_DENIED"
    allowed = [e for e in evs if e.kind == "flow" and e.verdict == "allowed"]
    assert allowed and allowed[0].dest_name == "pypi.org"
    # the non-SYN packet of the allowed connection and the reply are skipped
    assert len(allowed) == 1


def test_falco_parse():
    o = {"time": "2026-11-29T10:00:00.000000000Z", "rule": "agent-sandbox file open", "tags": ["agent-sandbox", "file"],
         "output_fields": {"k8s.ns.name": NS, "k8s.pod.name": "sbx-1", "fd.name": "/etc/shadow", "proc.exepath": "/usr/bin/cat",
                           "evt.type": "openat", "evt.res": "EACCES"}}
    e = parse_falco(o, NS)
    assert e.kind == "file" and e.path == "/etc/shadow" and e.verdict == "failed"
    assert parse_falco({"output_fields": {"k8s.ns.name": "other"}}, NS) is None


def test_hub_routes_by_pod_and_filters_warm_idle_events():
    hub = AuditHub()
    old = AuditEvent(time="2020-01-01T00:00:00Z", source="tetragon", kind="exec", pod="sbx-w-1")
    hub.ingest(old)  # warm pod idle-time event, before the claim
    hub.begin("sbx-w-1", "call1", since=time.time())
    now = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    hub.ingest(AuditEvent(time=now, source="tetragon", kind="exec", pod="sbx-w-1", binary="/bin/sh"))
    hub.ingest(AuditEvent(time=now, source="tetragon", kind="exec", pod="someone-else"))
    events, dropped, _ = hub.finish("call1", 0.05, wait_for_runner_exit=False)
    assert [e.binary for e in events] == ["/bin/sh"] and dropped == 0


def test_hub_cold_pod_keeps_early_events():
    hub = AuditHub()
    hub.ingest(AuditEvent(time="2020-01-01T00:00:00Z", source="hubble", kind="flow", pod="sbx-c"))
    hub.begin("sbx-c", "c", since=None)
    events, _, _ = hub.finish("c", 0.01, False)
    assert len(events) == 1


def test_hub_caps_events():
    hub = AuditHub(max_events_per_call=3)
    hub.begin("p", "c", since=None)
    for _ in range(10):
        hub.ingest(AuditEvent(time="2026-01-01T00:00:00Z", source="tetragon", kind="exec", pod="p"))
    events, dropped, _ = hub.finish("c", 0.01, False)
    assert len(events) == 3 and dropped == 7


def test_hub_stops_waiting_on_runner_exit():
    """After the runner's exit: the grace period, not the whole settle window."""
    hub = AuditHub(exit_grace=0.2)
    hub.begin("p", "c", since=None)
    hub.ingest(AuditEvent(time="2026-01-01T00:00:00Z", source="tetragon", kind="exit", pod="p",
                          args="/usr/bin/python3 -I /opt/agent-sandbox/runner.py run --nbytes 10"))
    t = time.monotonic()
    hub.finish("c", 5.0, wait_for_runner_exit=True)
    assert 0.15 <= time.monotonic() - t < 1.0


def test_late_events_still_attach_to_call():
    hub = AuditHub()
    hub.begin("p", "c", since=None)
    hub.finish("c", 0.01, False)
    hub.ingest(AuditEvent(time="2026-01-01T00:00:01Z", source="hubble", kind="flow", pod="p"))
    events, _ = hub.call_events("c")
    assert len(events) == 1


def test_detections_end_to_end():
    evs = tetragon_events() + [e for e in (parse_flow(o, NS) for o in load("hubble.jsonl")) if e]
    findings, risk = detect(evs, api_server_ips={"10.96.0.1"})
    rules = {f.rule for f in findings}
    assert {"cloud_metadata_access", "serviceaccount_token_access", "kernel_module_load",
            "seccomp_violation", "dns_exfiltration_suspect", "egress_denied", "resource_exhaustion"} <= rules
    assert risk == "critical"
    meta = next(f for f in findings if f.rule == "cloud_metadata_access")
    assert "169.254.169.254" in meta.summary


def test_benign_trail_scores_none():
    evs = [AuditEvent(time="t", source="tetragon", kind="exec", pod="p", binary="/usr/bin/python3"),
           AuditEvent(time="t", source="hubble", kind="flow", pod="p", dest_ip="151.101.0.223", dest_port=443,
                      verdict="allowed", dest_name="pypi.org")]
    assert detect(evs) == ([], "none")


def test_dns_exfil_heuristic():
    assert looks_like_dns_exfil("6d79736563726574746f6b656e3132333435363738.exfil.example.com")
    assert looks_like_dns_exfil("aGVsbG8gd29ybGQgdGhpcyBpcw.evil.io")
    assert not looks_like_dns_exfil("files.pythonhosted.org")
    assert not looks_like_dns_exfil("pypi.org")


def test_parse_time_nanoseconds_and_offsets():
    from agent_sandbox.audit.hub import parse_time
    a = parse_time("2026-11-29T10:00:01.123456789Z")
    b = parse_time("2026-11-29T11:00:01.123456+01:00")
    assert a is not None and abs(a - b) < 1e-5
    assert parse_time("garbage") is None


def test_events_trailing_the_runner_exit_are_kept():
    """runc: Tetragon reports the runner's exit, then Hubble's DNS proxy event
    arrives a little later. Every ingest wakes the collector; it must keep
    waiting out the grace period anyway, not stop at the first wake-up."""
    import threading
    hub = AuditHub(exit_grace=0.4)
    now = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    hub.begin("p1", "c1", since=time.time())
    hub.ingest(AuditEvent(time=now, source="tetragon", kind="exit", pod="p1",
                          args="-I /opt/agent-sandbox/runner.py run --nbytes 10"))

    def late():
        time.sleep(0.05)
        hub.ingest(AuditEvent(time=now, source="tetragon", kind="exit", pod="p1", args="main.py"))  # wake-up
        time.sleep(0.15)
        hub.ingest(AuditEvent(time=now, source="hubble", kind="dns", pod="p1", verdict="denied",
                              dest_name="6d79.exfil.example.com"))
    threading.Thread(target=late).start()
    events, dropped, waited_ms = hub.finish("c1", settle_s=3.0, wait_for_runner_exit=True)
    assert [e.source for e in events].count("hubble") == 1
    assert 350 <= waited_ms < 1500, "grace period, not the full settle window"
