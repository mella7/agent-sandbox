#!/usr/bin/env bash
# What you want to see when CI fails.
set +e
echo "::group::pods"; kubectl get pods -A -o wide; echo "::endgroup::"
echo "::group::sandbox pods"; kubectl -n agent-sandbox-pods describe pods | tail -200; echo "::endgroup::"
echo "::group::events"; kubectl get events -A --sort-by=.lastTimestamp | tail -80; echo "::endgroup::"
echo "::group::agent-sandbox logs"; kubectl -n agent-sandbox-system logs deploy/agent-sandbox --tail=300; echo "::endgroup::"
echo "::group::tetragon export (tail)"; kubectl -n tetragon logs ds/tetragon -c export-stdout --tail=100; echo "::endgroup::"
echo "::group::tracing policies"; kubectl get tracingpoliciesnamespaced -A -o wide; kubectl -n tetragon logs ds/tetragon -c tetragon --tail=100 | grep -iE "policy|error"; echo "::endgroup::"
echo "::group::cilium policies"; kubectl get cnp,ccnp -A; echo "::endgroup::"
echo "::group::hubble drops"; kubectl -n kube-system exec ds/cilium -- hubble observe --namespace agent-sandbox-pods --last 100 2>/dev/null; echo "::endgroup::"
echo "::group::seccomp on node"; docker exec agent-sandbox-worker ls -l /var/lib/kubelet/seccomp/agent-sandbox/; echo "::endgroup::"
