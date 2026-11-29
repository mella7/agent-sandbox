#!/usr/bin/env bash
# Positive control for the metadata test: an ordinary pod (no sandbox
# policies) on the sandbox node CAN read the fake metadata endpoint. If this
# fails, the metadata test would be proving nothing.
set -euo pipefail
kubectl -n agent-sandbox-ci delete pod imds-control --ignore-not-found >/dev/null
kubectl -n agent-sandbox-ci run imds-control --restart=Never --image=busybox:1.37 \
  --overrides='{"spec":{"nodeSelector":{"agent-sandbox.dev/sandbox-node":"true"}}}' \
  -- wget -qO- -T 5 http://169.254.169.254/latest/meta-data/iam/security-credentials/
kubectl -n agent-sandbox-ci wait --for=jsonpath='{.status.phase}'=Succeeded pod/imds-control --timeout=90s || {
  kubectl -n agent-sandbox-ci logs imds-control || true
  echo "control failed: fake IMDS not reachable from an unconfined pod" >&2
  exit 1
}
out=$(kubectl -n agent-sandbox-ci logs imds-control)
kubectl -n agent-sandbox-ci delete pod imds-control >/dev/null
if [[ "$out" != *ci-node-role* ]]; then
  echo "control failed: unexpected response: $out" >&2
  exit 1
fi
echo "control ok: unconfined pod reads the fake IMDS role ($out)"
