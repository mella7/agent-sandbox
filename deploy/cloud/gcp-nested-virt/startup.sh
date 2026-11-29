#!/usr/bin/env bash
# First-boot setup for the benchmark VM: Docker, kind, kubectl, helm, the repo.
set -euxo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y docker.io git python3-pip python3-venv cpu-checker jq
kvm-ok || echo "WARNING: no KVM - check enable_nested_virtualization"
modprobe vhost_vsock || true

curl -fsSLo /usr/local/bin/kind "https://kind.sigs.k8s.io/dl/v0.33.0/kind-linux-amd64" && chmod +x /usr/local/bin/kind
curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$(curl -fsSL https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl"
chmod +x /usr/local/bin/kubectl
curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash

# shellcheck disable=SC2154  # ${repo} is filled in by Terraform's templatefile()
git clone "${repo}" /opt/agent-sandbox
chmod -R a+rwX /opt/agent-sandbox
echo "ready: cd /opt/agent-sandbox && sudo KATA=1 VALUES=deploy/ci/values-bench.yaml ./hack/kind-up.sh" > /etc/motd
