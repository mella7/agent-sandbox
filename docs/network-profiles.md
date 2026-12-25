# Network profiles

A sandbox pod has no network unless its profile says otherwise. A profile is a
name an agent can ask for (`network_profile: "pypi-only"`); the Helm chart
turns each one into a CiliumNetworkPolicy that selects pods labelled
`agent-sandbox.dev/net-profile=<name>`.

## Layers

1. **Default deny** (`agent-sandbox-default-deny`): every sandbox pod, no
   ingress, no egress.
2. **Always deny** (`agent-sandbox-always-deny`, cluster-wide, `egressDeny`):
   link-local and metadata ranges (169.254.0.0/16, 100.100.100.200,
   168.63.129.16, fd00:ec2::254), private ranges outside the cluster, the
   node itself, other nodes, the API server. In Cilium, deny rules win over
   allow rules, so no profile can re-open these, even by mistake.
3. **Profile allow rules**: DNS to kube-dns *restricted to the profile's names*,
   then TCP 443 to the IPs those names resolved to, with the TLS SNI checked.

The `none` profile also gets `dnsPolicy: None` with `127.0.0.1` as the only
nameserver, so no DNS query leaves the pod at all.

## Why Cilium (and FQDN policies) are required

Standard Kubernetes NetworkPolicy only knows IPs and ports. "Allow pypi.org"
can't be written in it. pypi.org sits behind a CDN with many rotating
addresses; pinning today's IPs breaks tomorrow, and allowing the CDN's ranges
allows every other site on that CDN, attacker-controlled ones included.

Cilium solves it with its DNS proxy. Pods' DNS traffic is redirected through
it; it answers only for names the policy lists (anything else gets
`REFUSED`), and for every answer it programs the returned IPs into that pod's
allowlist for the TTL. So:

- `toFQDNs: matchName: pypi.org` allows exactly the addresses pypi.org
  resolved to *for this pod*.
- The DNS rule (`rules.dns: matchName`) is what stops DNS tunnelling. Without
  it, a pod could exfiltrate data as `<data>.attacker.com` lookups even with
  zero allowed IPs. The escape suite checks the answer is `REFUSED`, meaning
  the query never left the cluster, not just that it failed.

What you need:

- Cilium as the CNI (tested with 1.20), with the L7 proxy (default) for DNS
  and SNI rules. Hubble + hubble-relay for the network audit trail.
- kube-proxy replacement with `socketLB.hostNamespaceOnly=true`. Cilium then
  translates Service IPs to backends before policy, so `toEndpoints` rules
  for in-cluster destinations (kube-dns, above all) behave as written. The
  `hostNamespaceOnly` part matters for gVisor and Kata: by default Cilium
  does that translation inside the pod's `connect()` call, which a sandbox
  with its own network stack never makes. Without it, a gVisor pod's DNS
  packets keep the kube-dns Service IP, match no rule and are dropped, so
  every FQDN profile breaks and the DNS audit trail is empty.
  `hack/kind-up.sh` sets it. Found on the first real cluster run.

On a cluster without Cilium the network layer simply isn't there. The server
still works, but `none` does not mean no network. Don't run it like that.

## Shared CDN addresses and SNI

FQDN rules work at L3: once pypi.org resolves to a Fastly IP, the pod may
connect to that IP, whatever site it then asks Fastly for. With
`sniEnforcement: true` (default), each profile's 443 rule also carries
`serverNames`, so Cilium's proxy checks the TLS SNI and drops a handshake that
names a different host. What remains is a client that sends an allowed SNI
and then a different `Host` header inside the encrypted stream (domain
fronting). Most large CDNs now reject SNI/Host mismatches, but that's their
policy, not ours. See THREAT_MODEL.md.

## Adding a profile

```yaml
networkProfiles:
  - name: huggingface
    description: "Model downloads from the Hugging Face Hub"
    dns: true
    fqdns: [huggingface.co, cdn-lfs.huggingface.co, cdn-lfs-us-1.hf.co]
```

Wildcards (`matchPattern`) are possible in Cilium but left out of the chart on
purpose: `*.github.io` would let anyone with a GitHub Pages site receive data.

In-cluster destinations use `endpoints` (toFQDNs doesn't match cluster
endpoints):

```yaml
  - name: internal-docs
    description: "The internal docs service"
    dns: false
    fqdns: []
    endpoints:
      - selector:
          matchLabels:
            k8s:io.kubernetes.pod.namespace: docs
            k8s:app: docs-api
        ports: ["8080"]
```
