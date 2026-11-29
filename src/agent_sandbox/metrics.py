from prometheus_client import Counter, Gauge, Histogram

CALLS = Counter("agent_sandbox_calls_total", "Execute calls", ["runtime", "profile", "status", "warm"])
RISK = Counter("agent_sandbox_call_risk_total", "Calls by highest finding severity", ["runtime", "risk"])
FINDINGS = Counter("agent_sandbox_findings_total", "Detection findings", ["rule", "severity"])
AUDIT_EVENTS = Counter("agent_sandbox_audit_events_total", "Audit events attached to calls", ["source", "kind"])
INFLIGHT = Gauge("agent_sandbox_inflight_calls", "Calls currently running")
ACQUIRE = Histogram("agent_sandbox_acquire_seconds", "Time to get a running sandbox pod", ["runtime", "warm"],
                    buckets=(0.05, 0.1, 0.25, 0.5, 1, 2, 3, 5, 8, 13, 20, 40))
DURATION = Histogram("agent_sandbox_call_seconds", "End to end call duration", ["runtime"],
                     buckets=(0.1, 0.25, 0.5, 1, 2, 5, 10, 30, 60, 120, 300))
