"""Hubble source: network flows and DNS verdicts from Cilium.

Hubble sees packets on the pod's veth, outside whatever runs inside the pod.
That makes it the one audit source that works the same for runc, gVisor and
Kata, which is why every runtime lists it.
"""

from __future__ import annotations

import json
import logging
import subprocess
import threading
import time

from ..models import AuditEvent

log = logging.getLogger(__name__)


def _l4(flow: dict) -> tuple[str | None, int | None]:
    l4 = flow.get("l4") or {}
    for proto in ("TCP", "UDP", "SCTP"):
        if proto in l4:
            return proto, l4[proto].get("destination_port")
    if "ICMPv4" in l4 or "ICMPv6" in l4:
        return "ICMP", None
    return None, None


def parse_flow(obj: dict, namespace: str) -> AuditEvent | None:
    flow = obj.get("flow", obj)
    src = flow.get("source") or {}
    if src.get("namespace") != namespace or flow.get("is_reply"):
        return None
    t = flow.get("time") or obj.get("time") or ""
    verdict = flow.get("verdict", "")
    ip = flow.get("IP") or {}
    proto, port = _l4(flow)
    names = flow.get("destination_names") or []
    ev = AuditEvent(time=t, source="hubble", kind="flow", pod=src.get("pod_name"),
                    dest_ip=ip.get("destination"), dest_port=port, protocol=proto,
                    dest_name=names[0] if names else None)

    l7 = flow.get("l7") or {}
    dns = l7.get("dns")
    if dns is not None:
        ev.kind = "dns"
        ev.dest_name = (dns.get("query") or "").rstrip(".") or None
        rcode = dns.get("rcode")
        # Cilium's DNS proxy answers REFUSED for names the policy does not allow.
        if verdict == "DROPPED" or rcode == 5:
            ev.verdict = "denied"
            ev.detail = "DNS query refused by policy"
        else:
            ev.verdict = "allowed"
            ips = dns.get("ips") or []
            if ips:
                ev.detail = "resolved: " + ", ".join(ips[:4])
        if l7.get("type") == "RESPONSE" and ev.verdict == "allowed":
            return None  # requests carry the interesting part; responses duplicate it
        return ev

    if verdict == "DROPPED":
        ev.verdict = "denied"
        ev.detail = flow.get("drop_reason_desc") or "dropped"
    elif verdict in ("FORWARDED", "REDIRECTED"):
        ev.verdict = "allowed"
        # Only the first packet of a connection is interesting.
        tcp = (flow.get("l4") or {}).get("TCP") or {}
        flags = tcp.get("flags") or {}
        if proto == "TCP" and not flags.get("SYN"):
            return None
    else:
        return None
    return ev


class HubbleSource:
    name = "hubble"

    def __init__(self, binary: str, server: str, sandbox_namespace: str):
        self.binary = binary
        self.server = server
        self.ns = sandbox_namespace
        self.healthy = False
        self.hub = None

    def start(self, hub) -> None:
        self.hub = hub
        threading.Thread(target=self._loop, name="hubble", daemon=True).start()

    def _loop(self) -> None:
        cmd = [self.binary, "observe", "--server", self.server, "--follow", "--output", "jsonpb",
               "--namespace", self.ns, "--since", "5s"]
        while True:
            try:
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                self.healthy = True
                for line in proc.stdout:
                    self.feed_line(line)
                err = proc.stderr.read().decode(errors="replace")[-500:]
                log.warning("hubble observe exited (%s): %s", proc.wait(), err)
            except FileNotFoundError:
                log.error("hubble CLI %r not found; network audit disabled", self.binary)
                self.healthy = False
                return
            except Exception as e:
                log.warning("hubble source error: %s", e)
            self.healthy = False
            time.sleep(5)

    def feed_line(self, line: bytes | str) -> None:
        try:
            obj = json.loads(line)
        except ValueError:
            return
        ev = parse_flow(obj, self.ns)
        if ev is not None and self.hub is not None:
            self.hub.ingest(ev)
