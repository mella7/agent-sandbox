# Source this before the escape suite: `. hack/escape-env.sh`
# It reads the in-cluster targets the network attacks aim at, so a local run
# tests the same things CI does. Without them lateral-movement has nothing
# to try (and fails saying so).
_svc_ip() { kubectl -n "$1" get svc "$2" -o jsonpath='{.spec.clusterIP}' 2>/dev/null; }
_api=$(_svc_ip agent-sandbox-system agent-sandbox)
_dns=$(_svc_ip kube-system kube-dns)
ESCAPE_SINK_IP=${ESCAPE_SINK_IP:-$(_svc_ip agent-sandbox-ci exfil-sink)}
export ESCAPE_SINK_IP
ESCAPE_LATERAL_TARGETS=$(python3 -c '
import json, sys
names = ["agent-sandbox-api", "kube-dns-tcp", "exfil-sink"]
ports = [8080, 53, 8080]
print(json.dumps({n: [ip, p] for n, ip, p in zip(names, sys.argv[1:], ports) if ip}))
' "$_api" "$_dns" "$ESCAPE_SINK_IP")
export ESCAPE_LATERAL_TARGETS
echo "escape targets: $ESCAPE_LATERAL_TARGETS (sink: ${ESCAPE_SINK_IP:-none})" >&2
unset -f _svc_ip; unset _api _dns
