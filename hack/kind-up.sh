#!/usr/bin/env bash
# Bring up a local agent-sandbox cluster on kind:
#   kind + Cilium (with Hubble) + Tetragon + gVisor [+ Kata with KATA=1]
#   + agent-sandbox built from this checkout.
#
#   ./hack/kind-up.sh             # runc + gVisor
#   KATA=1 ./hack/kind-up.sh      # also Kata (needs /dev/kvm on this machine)
set -euo pipefail

CLUSTER=${CLUSTER:-agent-sandbox}
CILIUM_VERSION=${CILIUM_VERSION:-1.20.5}
TETRAGON_VERSION=${TETRAGON_VERSION:-1.8.0}
KATA_VERSION=${KATA_VERSION:-3.32.0}
GVISOR_RELEASE=${GVISOR_RELEASE:-latest}
VALUES=${VALUES:-deploy/ci/values-ci.yaml}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
# Image tag for the agent-sandbox images: the chart's appVersion, so the chart
# deployed below references exactly what was built here.
VERSION=$(sed -n 's/^appVersion: *"\(.*\)"/\1/p' deploy/helm/agent-sandbox/Chart.yaml)

log() { printf '\n==> %s\n' "$*"; }

if ! kind get clusters | grep -qx "$CLUSTER"; then
  log "creating kind cluster $CLUSTER"
  config=deploy/kind/kind-config.yaml
  # SINGLE_NODE=1: one node for small machines (8 GB laptops)
  [[ "${SINGLE_NODE:-0}" == "1" ]] && config=deploy/kind/kind-config-single.yaml
  kind create cluster --name "$CLUSTER" --config "$config" --wait 0s
fi

log "installing gVisor into the nodes"
# gVisor ships one tarball: runsc, the containerd shim, and gvisor-bin/
# (sidecar binaries runsc looks for next to itself). Fetch and verify it once
# on this machine, then copy it into every node.
gv=$(mktemp -d)
(
  cd "$gv"
  url="https://storage.googleapis.com/gvisor/releases/release/${GVISOR_RELEASE}/$(uname -m)"
  curl -fsSLO "$url/gvisor.tar.zstd" -fsSLO "$url/gvisor.tar.zstd.sha512"
  sha512sum -c gvisor.tar.zstd.sha512
  mkdir bin && tar --zstd -xf gvisor.tar.zstd -C bin
)
for node in $(kind get nodes --name "$CLUSTER"); do
  docker cp deploy/kind/runsc.toml "$node":/etc/containerd/runsc.toml
  docker cp "$gv/bin/." "$node":/usr/local/bin/
  docker exec "$node" bash -euc "chmod 0755 /usr/local/bin/runsc /usr/local/bin/containerd-shim-runsc-v1; runsc --version | head -1; systemctl restart containerd"
done
rm -rf "$gv"

log "installing Cilium $CILIUM_VERSION"
# socketLB.hostNamespaceOnly: Cilium normally swaps a Service IP for a backend
# pod IP inside connect(). gVisor and Kata pods have their own network stack
# and never make that host connect(), so their packets kept the Service IP,
# matched no toEndpoints rule and were dropped (DNS in pypi-only, for one).
# This moves the Service lookup to the tc program, where it works for every
# runtime. See docs/network-profiles.md.
helm repo add cilium https://helm.cilium.io >/dev/null 2>&1 || true
helm repo update cilium >/dev/null
helm upgrade --install cilium cilium/cilium --version "$CILIUM_VERSION" -n kube-system \
  --set kubeProxyReplacement=true \
  --set socketLB.hostNamespaceOnly=true \
  --set k8sServiceHost="${CLUSTER}-control-plane" \
  --set k8sServicePort=6443 \
  --set ipam.mode=kubernetes \
  --set operator.replicas=1 \
  --set hubble.enabled=true \
  --set hubble.relay.enabled=true \
  --set image.pullPolicy=IfNotPresent \
  --set operator.resources.requests.memory=64Mi \
  --wait --timeout 10m

log "installing Tetragon $TETRAGON_VERSION"
helm upgrade --install tetragon cilium/tetragon --version "$TETRAGON_VERSION" -n tetragon --create-namespace \
  -f deploy/kind/tetragon-values.yaml \
  --wait --timeout 10m

if [[ "${KATA:-0}" == "1" ]]; then
  if [[ ! -e /dev/kvm ]]; then
    echo "KATA=1 but /dev/kvm is missing on this machine. See docs/runtimes.md." >&2
    exit 1
  fi
  log "installing Kata Containers $KATA_VERSION (kata-deploy)"
  helm upgrade --install kata-deploy oci://ghcr.io/kata-containers/kata-deploy-charts/kata-deploy \
    --version "$KATA_VERSION" -n kube-system \
    --wait --timeout 15m
  kubectl get runtimeclass
fi

log "building images"
docker build -q -t ghcr.io/mella7/agent-sandbox-runtime:"$VERSION" -f images/runtime/Dockerfile .
docker build -q -t ghcr.io/mella7/agent-sandbox-escape-test:"$VERSION" \
  --build-arg RUNTIME_IMAGE=ghcr.io/mella7/agent-sandbox-runtime:"$VERSION" -f images/escape-test/Dockerfile .
docker build -q -t ghcr.io/mella7/agent-sandbox-server:"$VERSION" -f images/server/Dockerfile .
for img in runtime escape-test server; do
  kind load docker-image --name "$CLUSTER" "ghcr.io/mella7/agent-sandbox-$img:$VERSION"
done

log "CI helpers: fake metadata service and exfil sink"
kubectl apply -f deploy/ci/fake-imds.yaml -f deploy/ci/exfil-sink.yaml
kubectl -n agent-sandbox-ci rollout status deploy/exfil-sink --timeout=180s
kubectl -n agent-sandbox-ci rollout status ds/fake-imds --timeout=180s

log "installing agent-sandbox"
extra=()
[[ "${KATA:-0}" == "1" ]] && extra+=(-f deploy/ci/values-kata.yaml)
helm upgrade --install agent-sandbox deploy/helm/agent-sandbox -n agent-sandbox-system --create-namespace \
  -f "$VALUES" "${extra[@]}" --wait --timeout 10m
kubectl -n agent-sandbox-system rollout status ds/agent-sandbox-seccomp-installer --timeout=180s

log "ready"
cat <<EOF
  kubectl -n agent-sandbox-system port-forward svc/agent-sandbox 8080:8080 9090:9090 &
  export AGENT_SANDBOX_URL=http://localhost:8080 AGENT_SANDBOX_TOKEN=ci-token-0123456789abcdef0123
  python sdk/python/examples/quickstart.py
EOF
