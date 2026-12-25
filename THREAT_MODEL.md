# Threat model

## What we're defending against

**The attacker controls the code.** That covers a prompt-injected agent (the
README in `demo/` is a realistic example), a malicious package the agent
installs, a model that writes something destructive by accident, and a user
who sends hostile code on purpose. We assume the code is written by someone
who knows exactly how this sandbox works and has read this document.

What they want, roughly in order of damage:

1. **Escape to the node**: kernel exploit, container breakout, host files.
2. **Credentials**: cloud instance credentials via the metadata endpoint, a
   Kubernetes service account token, anything in env vars or mounted files.
3. **Exfiltration**: get data out, including the agent's own context, which
   was in the code or the input files.
4. **Lateral movement**: reach the API server, other services, other pods,
   the agent-sandbox API itself.
5. **Denial of service**: exhaust the node (PIDs, disk, memory) or the
   control plane (huge output).
6. **Persistence and deception**: survive the call, poison the next call,
   forge the result, or act without leaving a trace.

Out of scope: a malicious cluster admin, a compromised node, supply chain of
the base images, and hardware side channels (see "What this does not stop").

## Trust boundaries

```
 agent / MCP host ──API key──▶ agent-sandbox server ──K8s API──▶ sandbox pod
       (trusted)                (trusted, scoped)                (UNTRUSTED)
                                       ▲
                     Tetragon / Hubble / Falco (trusted, out of band)
```

Everything that comes out of the sandbox pod is untrusted: stdout, exit code,
output files, even the runner's report. The audit trail is trusted because it
is collected from outside the pod.

## Layers: what each one stops and what it doesn't

### 1. Runtime (`runtimeClassName`)

| | Stops | Doesn't stop |
|---|---|---|
| **runc** | nothing on its own; it's the baseline the other layers harden | any kernel bug reachable through allowed syscalls |
| **gVisor** (default) | most kernel exploits: the app talks to the Sentry, a Go reimplementation of Linux, and the Sentry uses a small set of host syscalls under its own seccomp filter | bugs in the Sentry itself, or in the host syscalls it still uses |
| **Kata** | kernel exploits stay in the guest kernel; escaping needs a hypervisor bug | hypervisor / virtio device bugs; costs a VM per call |

**Default: gVisor.** It removes the shared-kernel attack surface for the
common case, runs anywhere (including CI without KVM) and keeps network audit
through Hubble. The price is visibility: host eBPF can't see inside it (see
docs/audit.md). runc stays available for the full-audit case, and the
admission policy can refuse runc entirely (`allowRunc: false`).

### 2. Pod security context

| Control | Stops | Doesn't stop |
|---|---|---|
| Random non-root UID per pod (100000-1999999) | root-in-container tricks; makes `RLIMIT_NPROC` per-pod instead of per-node; UID collisions between concurrent sandboxes | a kernel bug that ignores UIDs |
| `allowPrivilegeEscalation: false` (no_new_privs) | setuid/setgid binaries and file capabilities granting privileges on exec | nothing beyond that, by design |
| `capabilities: drop: [ALL]` | raw sockets, mount, ptrace of others, chown tricks, most privileged ops | operations that need no capability |
| `readOnlyRootFilesystem` | tampering with the image, the runner, the libraries | writes to `/tmp` (by design) and `/dev/shm` (bounded by the memory cgroup) |
| no host namespaces, one container, no init or ephemeral containers | the usual pod-spec escape routes | n/a |

User namespaces (`hostUsers: false`) are supported per runtime but **off by
default**: they need runc 1.2+, kernel 6.3+ with idmapped tmpfs, and not every
runtime supports them yet. Turn them on for runc where your nodes allow it.

### 3. seccomp tripwire profile

Generated from moby's default allowlist (`hack/gen-seccomp.py`). Everything not
on the allowlist returns `EPERM`. A set of syscalls that ordinary code never
needs and that show up again and again in escapes and kernel exploits is
**killed** instead: module loading, kexec, `unshare`/`setns`/`clone(CLONE_NEWUSER)`,
`mount` and the new mount API, `bpf`, `io_uring_*`, `userfaultfd`,
`perf_event_open`, keyrings, `open_by_handle_at`, `ptrace`, `process_vm_*`.

**Why kill instead of EPERM:** seccomp decides before any syscall tracepoint or
kprobe runs, so an `EPERM` from seccomp leaves no trace anywhere. A kill goes
through `force_sig_seccomp()`, which Tetragon hooks, so the trail says
"killed on `finit_module`". An attacker probing the kernel gets one try and a
permanent record. Legitimate code doesn't call these.

Doesn't stop: bugs in allowed syscalls. That's what gVisor/Kata are for.
Runtime notes: gVisor applies the pod's profile only with `oci-seccomp=true`
(set in `deploy/kind/runsc.toml`); Kata applies it in the guest only when
guest seccomp is enabled in its configuration.

### 4. No credentials in the pod

`automountServiceAccountToken: false`, a dedicated ServiceAccount with no
bindings, `enableServiceLinks: false` (no `*_SERVICE_HOST` map of the
cluster), an env of just `HOME` and `TMPDIR`. Input is what the caller sends.

Doesn't stop: the caller putting secrets into `env` or `files`. If the agent
holds a secret and passes it in, the code has it. The network layer then
decides whether it can go anywhere.

### 5. Network (Cilium)

Default deny in both directions; a cluster-wide `egressDeny` for metadata
ranges, private ranges, nodes and the API server that no profile can
override; per-profile FQDN allowlists where DNS answers are restricted to the
allowed names and TLS SNI is checked. Details in docs/network-profiles.md.

| Stops | Doesn't stop |
|---|---|
| metadata credential theft (also killed by Tetragon on runc) | exfiltration *to an allowed destination*: `pypi-only` allows pypi.org, which logs query strings; `github` allows `git push` with the attacker's own token |
| DNS tunnelling (queries for other names get `REFUSED` in-cluster) | domain fronting through an allowed CDN (SNI checked, Host header inside TLS is not) |
| lateral movement to cluster services, the API server, the agent-sandbox API | timing/covert channels through allowed connections |
| SSRF into the VPC / on-prem ranges | |

**Default: `none`.** No network, no resolver. Every profile is an explicit
decision to open an exfiltration path; that's how they should be reviewed.

### 6. Resources and time

| Control | Stops |
|---|---|
| CPU/memory limits (Guaranteed QoS) | starving neighbours; OOM is contained to the pod |
| `/tmp` as memory-backed emptyDir with `sizeLimit` | disk fill: tmpfs enforces the size synchronously (`ENOSPC`), unlike disk-backed emptyDir, which is only evicted after the fact |
| `RLIMIT_FSIZE`, `RLIMIT_NOFILE`, `RLIMIT_NPROC` (per unique UID) | single huge files, fd exhaustion, fork bombs |
| kubelet `podPidsLimit` on sandbox nodes | fork bombs that dodge RLIMIT_NPROC (it's per UID; the pids cgroup is per pod) |
| output caps (1 MiB stdout/stderr, 8 MiB files), request size caps | control-plane DoS through huge output |

**Three deadlines, because the first two can be defeated:** the runner kills
the process group at the timeout, but the code runs as the runner's UID and
can `SIGSTOP` it (the escape suite does exactly that). The server's exec
deadline (timeout + grace) can't be touched from inside: when it fires, the
pod is deleted with grace period 0. If the server itself dies,
`activeDeadlineSeconds` kills the pod and the janitor deletes it.

### 7. Admission (the cluster checks the server's work)

Pod Security `restricted` on the sandbox namespace, plus a
ValidatingAdmissionPolicy that pins the exact shape of a sandbox pod: managed
label, known network profile (immutable after creation), no token, the
runner ServiceAccount, read-only root, all capabilities dropped, limits,
bounded deadline, emptyDir only, allowlisted images, known runtime classes,
the agent-sandbox seccomp profile. `tests/test_admission_cel.py` runs these
CEL rules against `podspec.py` output and twenty weakened variants.

Stops: a bug in the server, or a compromised server, creating anything more
powerful than a sandbox pod. The server's RBAC is pods + pods/exec in one
namespace; the escape suite checks it can't read secrets or touch policies.

Doesn't stop: a compromised server can still exec into running sandbox pods
and read in-flight inputs and outputs of other calls. Treat the server as
trusted with call data.

### 8. Control plane hardening against the sandbox

- The runner is non-dumpable (`PR_SET_DUMPABLE=0`): same-UID code can't
  ptrace it or open `/proc/<runner>/fd/*`.
- The result frame carries a per-call nonce delivered on stdin, which user
  code never sees. A leftover process appending a fake frame is ignored.
- Output files: regular files only, no symlinks, no hard links, re-validated
  by the server (paths, encoding, sizes) because the pod's report is
  untrusted.
- Fresh pod per call, deleted afterwards: nothing persists between calls, and
  every audit event maps to exactly one call. Sessions are the deliberate
  exception, see 10.

### 9. Audit and detection

Tetragon (runc), Falco's gVisor engine (gVisor) and Hubble (all runtimes)
collect what happened, outside the pod. Findings with severities turn that into
something an agent platform can act on, and the server acts on them itself:
see 11.

Doesn't stop anything by itself (except Tetragon's metadata kill). Limits:
host eBPF is blind inside gVisor and Kata; rate-limited events collapse
repeats; `max_events_per_call` truncates; the Tetragon export path can drop
events under extreme load. `audit_coverage` in every response says what was
observable, so absence of evidence isn't presented as evidence of absence.

### 10. Sessions (opt-in state across calls)

A session keeps one pod for several calls, so an agent can install something
and use it in the next step. That gives up "nothing persists between calls"
inside the session, on purpose. What still holds:

- Sessions are per key: another key's session id answers 404, so ids can't be
  probed or hijacked.
- Between calls the runner kills every process the previous call left
  (`kill(-1)` as the sandbox UID), so a background process can't watch or
  tamper with the next call. Files persist; processes don't.
- Each call still gets its own audit trail: events are routed to the call
  that was running when they happened, not just by pod.
- A call scoring `high` or above ends the session and deletes the pod. A
  timeout ends it too, since the pod's state is then unknown.
- TTL, idle timeout and a call limit bound how long a pod lives.

What doesn't: a call can leave files that change what the next call does (a
poisoned `sitecustomize.py`, a tampered package). Within a session that's the
same agent poisoning itself; the trust boundary is the session, not the call.
Don't share a session between tasks that shouldn't trust each other.

### 11. Keys, quarantine, receipts, alerts

- **Per-key policy** limits runtimes, network profiles, images, timeouts,
  concurrency, rate and sessions per key. Calls, audit trails and sessions
  are visible only to the key that made them, or to admin keys.
- **Quarantine**: after a call at or above `quarantine.on`, the server
  refuses the same scope (the session, the `agent_session` label under the
  same key) until it expires or an admin releases it. This used to live in
  the MCP server, where a hijacked agent could reset it by reconnecting.
- **Receipts** are Ed25519 signatures over the hashes of the code, inputs,
  outputs and the full audit trail, plus runtime, profile, key, risk and
  findings. They prove this server, holding this key, issued this record and
  that it hasn't changed. They don't prove stdout is true: stdout comes from
  the untrusted pod. Protect the signing key like any signing key; whoever
  has it can issue receipts.
- **Alerts** leave through an explicit egress allowlist (`alertEgressFQDNs`);
  webhook URLs and HMAC keys come from a Secret, not the ConfigMap.

Sessions, quarantines and the recent-calls list live in the server's memory.
A restart forgets them: open sessions close (their pods are reaped by the
janitor), and quarantines lift. The chart refuses several replicas while
sessions or quarantine are on, because a quarantined agent could otherwise
keep going on another replica.

## What this does not stop

- **0-days in the layer you picked.** runc + a kernel bug in an allowed
  syscall is a node compromise. gVisor or Kata narrow this a lot; they don't
  make it zero.
- **Hardware side channels.** Sandboxes share CPUs with whatever else runs on
  the node. Use dedicated sandbox nodes (`sandboxNodeSelector`), and dedicated
  cores if your threat model includes Spectre-class attacks.
- **Exfiltration through what you allowed.** Every non-`none` profile is a
  channel. The audit trail shows the connections, not the bytes.
- **Misuse of results.** If the agent pipes sandbox output into another tool
  with more privileges, the sandbox can't help. Output is attacker-controlled
  text.
- **Multi-tenant isolation at the API level.** Per-key policies and per-key
  visibility separate callers at the API, but their sandboxes still share
  nodes, isolated only by the layers above. Put tenants that must not share
  hardware on separate node pools.
- **A quarantine outliving a restart.** Quarantines are in memory; restarting
  the server lifts them. If that matters, alert on them (alerts fire when the
  quarantine starts) and act outside the sandbox too.

## Testing it

`escape-tests/` runs 20+ attacks against a real cluster on every change (kind
with Cilium, Tetragon and gVisor in CI), checking each one is blocked *and*
recorded. Positive controls prove the attacks would work without the
defences: an unconfined pod reads the fake metadata service, the same POST
reaches the sink when a profile allows it, and the whole suite is run against
an unsandboxed backend in CI where it must fail.
