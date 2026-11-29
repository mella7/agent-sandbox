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
  every audit event maps to exactly one call.

### 9. Audit and detection

Tetragon (runc), Falco's gVisor engine (gVisor) and Hubble (all runtimes)
collect what happened, outside the pod. Findings with severities turn that into
something an agent platform can act on; the MCP server quarantines the session
after a `high` call.

Doesn't stop anything by itself (except Tetragon's metadata kill). Limits:
host eBPF is blind inside gVisor and Kata; rate-limited events collapse
repeats; `max_events_per_call` truncates; the Tetragon export path can drop
events under extreme load. `audit_coverage` in every response says what was
observable, so absence of evidence isn't presented as evidence of absence.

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
- **Multi-tenant isolation at the API level.** API keys identify callers for the
  audit log; they don't isolate them from each other on shared nodes beyond
  what the layers above provide.

## Testing it

`escape-tests/` runs 20+ attacks against a real cluster on every change (kind
with Cilium, Tetragon and gVisor in CI), checking each one is blocked *and*
recorded. Positive controls prove the attacks would work without the
defences: an unconfined pod reads the fake metadata service, the same POST
reaches the sink when a profile allows it, and the whole suite is run against
an unsandboxed backend in CI where it must fail.
