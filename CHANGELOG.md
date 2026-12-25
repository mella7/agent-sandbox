# Changelog

## 0.2.0

The server now acts on what it sees, and agents can keep state when they
need it.

### Added

- **Sessions**: one sandbox kept across several calls (HTTP, gRPC, SDK, CLI,
  MCP `--stateful`). Each call is audited on its own; leftover processes are
  killed between calls; a `high` call, a timeout, the TTL, idling or the call
  limit ends the session.
- **Per-key policy**: allowed runtimes, network profiles and images, maximum
  timeout, concurrency, calls per minute, sessions on or off, admin keys.
- **Server-side quarantine**: after a `high` call, the agent (its session,
  its `agent_session` label) is refused until the quarantine expires or an
  admin releases it. Replaces the MCP-only quarantine of 0.1.
- **Signed receipts**: every result carries an Ed25519-signed record of what
  ran and what was seen (hashes of code, inputs, outputs and audit trail).
  Verify with `/v1/receipts/verify`, the SDK, the CLI or the web UI.
- **Alerts**: findings to webhooks (JSON with optional HMAC signature, or
  Slack).
- **Calls API** (`/v1/calls`) and a **web UI** (`/ui/`) with a per-call trace
  view and in-browser receipt verification.
- **CLI**: `agent-sandbox run | calls | verify | session`.
- **gRPC**: session calls, receipts and quarantine info in responses, v2
  errors with details in trailing metadata.
- **Helm**: values for all of the above; a receipt signing key generated
  once and kept across upgrades; egress for alert webhooks.

### Fixed

- gVisor and Kata pods couldn't use DNS in FQDN profiles on Cilium with
  kube-proxy replacement: Service IPs weren't translated for sandboxes with
  their own network stack. `kind-up.sh` now sets
  `socketLB.hostNamespaceOnly=true`; documented as a requirement.
- gRPC `GetCallAudit` returned any call's audit trail to any valid key; it
  now follows the HTTP rule (the calling key or an admin).
- The `lateral-movement` escape test passed without testing anything when
  run outside CI; targets now come from `hack/escape-env.sh`, and the test
  fails when it has none.
- The local backend applied the per-UID process limit to the developer's own
  UID, so every fork failed.
- A key with a timeout cap below the server default was refused even when it
  asked for no timeout.
- runc audit trails lost events that arrive just after the sandboxed
  process exits (Hubble's DNS proxy records, so DNS exfiltration attempts
  went unrecorded): the hub now keeps collecting for a grace period
  (`audit.exit_grace_seconds`).
- Tetragon policies used `matchActions` with return-value filters, so their
  rate limit was spent by the calls the filter discarded: a fork bomb's
  refused `clone` was never recorded. They now use `matchReturnActions`;
  `clone3` is hooked as well.
- The escape suite reported masked `/proc` files (`/dev/null` bind mounts)
  as host-file leaks.
- The server couldn't read the chart-generated receipt key (mode 0400 on a
  root-owned Secret file); the pod now uses `fsGroup`.
- CI: kubeconform has no schema for Tetragon's policy kinds (now skipped
  there, still validated by the e2e cluster); the kind setup fetches gVisor
  from the release tarball.

## 0.1.0

First release: one call, one pod; runc, gVisor, Kata; Cilium network
profiles; Tetragon, Hubble and Falco audit with findings; escape suite in CI;
benchmarks; MCP server and Python SDK.
