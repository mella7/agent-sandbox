"""Push findings to webhooks (generic JSON or Slack) as calls finish.

Delivery runs on a background thread with a bounded queue and a few
retries, so a slow or dead webhook never slows down a call.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import queue
import threading
import time
import urllib.request

from .config import AlertSink
from .models import SEVERITY_ORDER

log = logging.getLogger(__name__)


def slack_body(event: dict) -> dict:
    icon = {"critical": ":rotating_light:", "high": ":warning:"}.get(event["risk"], ":information_source:")
    lines = [f"{icon} *agent-sandbox: {event['risk']} risk* in call `{event['call_id']}`"]
    who = event["principal"] + (f" / {event['labels']}" if event.get("labels") else "")
    lines.append(f"key: {who}  runtime: {event['runtime']}  network: {event['network_profile']}")
    for f in event["findings"][:6]:
        lines.append(f"- [{f['severity']}] {f['summary']}")
    if event.get("quarantined"):
        lines.append(f"Quarantined: {', '.join(event['quarantined'])}")
    if event.get("url"):
        lines.append(event["url"])
    return {"text": "\n".join(lines)}


class AlertDispatcher:
    def __init__(self, sinks: list[AlertSink], max_queue: int = 1000):
        self.sinks = sinks
        self._q: queue.Queue = queue.Queue(maxsize=max_queue)
        self.sent = 0
        self.failed = 0
        if sinks:
            threading.Thread(target=self._loop, name="alerts", daemon=True).start()

    def publish(self, event: dict) -> None:
        risk = event.get("risk", "none")
        for sink in self.sinks:
            if SEVERITY_ORDER.get(risk, 0) >= SEVERITY_ORDER[sink.min_risk]:
                try:
                    self._q.put_nowait((sink, event))
                except queue.Full:
                    self.failed += 1
                    log.error("alert queue full, dropping alert for %s", event.get("call_id"))

    def _loop(self) -> None:
        while True:
            sink, event = self._q.get()
            body = slack_body(event) if sink.format == "slack" else {"type": "agent_sandbox.finding", **event}
            data = json.dumps(body).encode()
            headers = {"content-type": "application/json", "user-agent": "agent-sandbox"}
            secret = os.environ.get(sink.secret_env) if sink.secret_env else None
            if secret:
                headers["x-agent-sandbox-signature"] = "sha256=" + hmac.new(secret.encode(), data, hashlib.sha256).hexdigest()
            url = sink.resolved_url()
            if not url:
                self.failed += 1
                log.error("alert sink %s: env var %s is empty, alert dropped", sink.name, sink.url_env)
                continue
            for attempt in range(4):
                try:
                    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
                    with urllib.request.urlopen(req, timeout=10) as r:
                        if r.status < 300:
                            self.sent += 1
                            break
                except Exception as e:
                    if attempt == 3:
                        self.failed += 1
                        log.error("alert to %s failed: %s", sink.name, e)
                    time.sleep(2 ** attempt)
