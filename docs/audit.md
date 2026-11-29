# Audit trail

Every call comes back with the list of things the code did that the kernel or
the network saw: processes started, files opened outside `/tmp`, connections
tried, syscalls seccomp killed, writes that hit a limit. The pod can't edit
this list. It is collected outside the pod and joined to the call by pod name
(each pod serves exactly one call) with the `agent-sandbox.dev/call-id` label
as a second key.

## Where events come from

| Source | Sees | How it reaches the server |
|---|---|---|
| **Tetragon** | exec/exit, file opens (successful via `security_file_open`, failed via `sys_openat` return codes), `connect()` attempts with destination, seccomp kills with the syscall number, refused `clone()` (pids limit), `write()` hitting ENOSPC, setuid-family calls | each agent's JSON export, tailed through the Kubernetes log API (`pods/log` in the `tetragon` namespace) |
| **Hubble** | every flow leaving the pod with the Cilium verdict (forwarded / dropped + reason), DNS queries with the proxy's answer | `hubble observe --follow -o jsonpb` against hubble-relay |
| **Falco (gVisor engine)** | exec, opens and connects *inside* gVisor, read from the Sentry's runtime-monitoring stream | Falco `http_output` to `POST /v1/audit/falco` |
| **server** | lifecycle: pod ready (warm/cold), deadline kill, pod deleted | in-process |

Events that arrive after the response (Hubble relay can lag) still attach to
the call and are readable at `GET /v1/calls/{id}/audit`.

## The visibility problem: stronger isolation, less to see

This is the main design constraint, and it's why the answer to "Tetragon or
Falco?" is "both, per runtime".

- **runc**: the code's syscalls run on the host kernel. Tetragon's kprobes see
  all of them. Full audit.
- **gVisor**: the code's syscalls are served by the Sentry, a kernel written in
  Go running in user space. The host kernel only sees the Sentry's own (heavily
  filtered) syscalls. Tetragon on the host can't tell `cat /etc/shadow` from
  anything else. What still works: Hubble, because gVisor's network stack
  still sends real packets out of the pod's veth. For process and file events
  you need gVisor's own runtime monitoring, which Falco consumes.
- **Kata**: the code runs under a guest kernel inside a VM. The host sees QEMU
  or Cloud Hypervisor. Hubble still sees packets on the tap/veth. There is no
  supported way to get process-level events out of the guest from the host;
  you'd need an agent in the guest image.

| | process | file | network |
|---|---|---|---|
| runc | Tetragon | Tetragon | Tetragon + Hubble |
| gVisor | Falco (gVisor engine) | Falco (gVisor engine) | Hubble (+ Falco) |
| Kata | none | none | Hubble |

Every response carries `audit_coverage` saying which of these the runtime had,
so an empty trail on Kata reads as "not observable" rather than "nothing
happened". The escape suite uses the same field: on a runtime that can't see a
category, it reports the expectation as *not observable* instead of passing it.

## Why Tetragon for runc, rather than Falco

Both run eBPF on the host. For this job Tetragon fits better:

1. **Arbitrary kernel functions.** The most useful hook here is
   `force_sig_seccomp()`, the kernel path that delivers a seccomp kill. Its
   first argument is the syscall number. seccomp rejects a syscall before any
   syscall tracepoint fires, so a plain `EPERM` from seccomp is invisible to
   every syscall-based tool. The profile kills on its tripwire syscalls
   instead, and Tetragon records which one. Falco's event set is syscalls plus
   a fixed list of extras; it can't hook an arbitrary kernel function.
2. **Filtering in the kernel.** `podSelector`, namespace scoping, `matchArgs`
   and `matchReturnArgs` are evaluated in BPF. Hooks like `sys_openat` fire for
   every process on the node; only sandbox-pod events matching the selectors
   ever reach user space. `rateLimit` keeps a fork bomb from producing millions
   of events.
3. **Enforcement in the same place.** The metadata policy doesn't just record a
   connect to `169.254.0.0/16`, it sends SIGKILL from the kprobe, synchronously.
   That's a second layer under the Cilium deny rule.
4. **Kubernetes-native policy.** `TracingPolicyNamespaced` objects ship in the
   Helm chart next to the network policies they complement.

Falco is better at rules people can read and at its ecosystem. And it is the
only one of the two with a gVisor engine, which settles it for gVisor pods.

## Event shape

Normalized across sources (`src/agent_sandbox/models.py`):

```json
{"time": "2026-11-29T10:00:05.123456789Z", "source": "tetragon", "kind": "seccomp",
 "pod": "sbx-3f9a1c2b7d10", "pid": 4242, "uid": 123456, "binary": "/usr/bin/python3",
 "args": "/usr/bin/python3 main.py", "syscall": "finit_module", "verdict": "killed",
 "policy": "agent-sandbox-refusals", "detail": "seccomp killed the process on finit_module"}
```

`kind` is one of `exec`, `exit`, `file`, `connect`, `dns`, `flow`, `seccomp`,
`syscall`, `lifecycle`. `verdict` is `observed`, `allowed`, `denied`, `failed`
or `killed`.

## Findings

`src/agent_sandbox/audit/detections.py` turns the trail into findings with a
severity, and the call gets the highest one as `risk`. Examples:
`cloud_metadata_access` (critical), `serviceaccount_token_access` (critical),
`kernel_module_load` (critical), `namespace_escape_attempt` (critical),
`dns_exfiltration_suspect` (high), `egress_denied` (medium),
`resource_exhaustion` (medium).

The sandbox already blocked these. The finding exists so the *agent platform*
learns that the agent tried. The MCP server uses it directly: after a `high`
or `critical` call, the session refuses further calls until someone looks.

## Noise

The file policy skips successful opens under the interpreter's own paths
(`/usr/lib/`, `/usr/local/lib/`, ...) and everything under `/tmp`. Failed
opens are always kept. A Python one-liner produces a handful of events, not
hundreds. `audit.max_events_per_call` (default 2000) caps a call;
`audit_dropped` says how many were cut.
