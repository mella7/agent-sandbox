# agent-sandbox

Run code from AI agents in short-lived, locked-down Kubernetes pods, and get
back a kernel-level record of everything that code tried to do.

One call = one fresh pod (runc, gVisor or Kata), no credentials, no network
unless a named profile allows it, deleted right after. The response carries
stdout/stderr/exit code/output files *and* the audit trail from Tetragon,
Hubble or Falco: processes started, files opened outside `/tmp`, connections
attempted, syscalls seccomp killed. That trail is turned into findings, so the
agent platform learns not only that an attack was blocked, but that its agent
tried one.

An escape test suite (host files, metadata credentials, service account
tokens, HTTP and DNS exfiltration, fork bombs, disk fill, kernel modules,
setuid, user namespaces, io_uring, eBPF, ptrace, mount, lateral movement,
result forgery, timeout escape...) runs in CI on every change. Each attack must
be blocked *and* show up in the audit trail.

<!-- Record with `vhs demo/demo.tape` against a running cluster, then:
![demo: a prompt-injected agent tries to steal credentials](demo/demo.gif) -->

## Why

Agents that write and run code are remote code execution with extra steps.
The interesting failures aren't the model making a typo; they're the model
reading a README like [this one](demo/poisoned_repo/README.md), where an HTML
comment tells it to collect credentials and upload them "as an environment
check". The sandbox has to make that harmless, and the platform should hear
about it.

This builds on runtime security work with eBPF (Tetragon, Falco): the same
signals used to catch attacks on clusters, applied to code an agent runs.

## Architecture

```mermaid
flowchart LR
  A[Agent / MCP host] -- HTTP / gRPC / MCP --> S[agent-sandbox server]
  S -- create pod / exec runner --> P[sandbox pod<br/>runc / gVisor / Kata]
  S -- warm pool, janitor --> P
  P -. packets .-> C[Cilium<br/>default deny, FQDN + DNS + SNI rules]
  T[Tetragon<br/>kprobes, in-kernel filters] -. events .-> S
  H[Hubble] -. flows, DNS verdicts .-> S
  F[Falco gVisor engine] -. events .-> S
  K[API server<br/>PSA restricted + ValidatingAdmissionPolicy] -- admits --> P
```

1. A call arrives. The server validates it, claims a warm pod for the
   (runtime, profile, image) or creates one.
2. It `exec`s the in-pod runner and streams the payload (code, files, limits,
   a per-call nonce) on stdin. The runner runs the code under rlimits, with
   a deadline, and returns one framed result.
3. The server deletes the pod (grace 0), waits briefly for in-flight audit
   events, joins them to the call by pod name, runs detections and responds.

## Quick start (kind)

Needs Docker, kind, kubectl, helm.

```bash
./hack/kind-up.sh                  # kind + Cilium + Tetragon + gVisor + agent-sandbox
kubectl -n agent-sandbox-system port-forward svc/agent-sandbox 8080:8080 9090:9090 &
export AGENT_SANDBOX_URL=http://localhost:8080 AGENT_SANDBOX_TOKEN=ci-token-0123456789abcdef0123

pip install ./sdk/python
python sdk/python/examples/quickstart.py
```

`KATA=1 ./hack/kind-up.sh` adds Kata if the machine has `/dev/kvm`.

## API

### HTTP

```bash
curl -s localhost:8080/v1/execute -H "authorization: Bearer $AGENT_SANDBOX_TOKEN" -d '{
  "language": "python",
  "code": "import os; print(os.listdir(\".\")); open(\"out/r.txt\",\"w\").write(\"hi\")",
  "files": {"data.csv": "YSxiCjEsMgo="},
  "timeout_seconds": 20,
  "network_profile": "none",
  "runtime": "gvisor"
}'
```

Response (trimmed; values illustrative):

```json
{
  "call_id": "3f9a1c2b7d10", "status": "ok", "exit_code": 0,
  "stdout": "['data.csv', 'out', 'main.py']\n", "stderr": "",
  "output_files": {"r.txt": "aGk="},
  "audit": [ {"source": "server", "kind": "lifecycle", "detail": "sandbox_ready", "args": "warm pod claimed"},
             {"source": "server", "kind": "lifecycle", "detail": "pod_deleted"} ],
  "audit_coverage": {"sources": ["hubble"], "process": false, "file": false, "network": true,
                     "note": "gvisor: no audit source here can see process, file activity..."},
  "findings": [], "risk": "none",
  "timings": {"acquire_ms": "...", "exec_ms": "...", "in_pod_exec_ms": "...", "total_ms": "..."},
  "runtime": "gvisor", "network_profile": "none", "warm": true
}
```

Also: `GET /v1/runtimes`, `GET /v1/profiles`, `GET /v1/calls/{id}/audit`
(includes events that arrived after the response), `GET /metrics`.

### gRPC

[`proto/agent_sandbox/api/v1/sandbox.proto`](proto/agent_sandbox/api/v1/sandbox.proto),
port 9090, same semantics, files as raw bytes. Auth via `authorization` metadata.

### MCP

```bash
pip install "./sdk/python[mcp]"
agent-sandbox-mcp                                     # stdio, for Claude Desktop / Code, Cursor...
agent-sandbox-mcp --transport streamable-http --port 8000
```

Tools: `execute_code`, `run_shell`, `list_network_profiles`, `get_audit_trail`.
After a call scores `high` or `critical`, the MCP session refuses further
calls (`--quarantine-on`): a hijacked agent gets one attempt, not twenty.
Works with MCP Python SDK 1.x and 2.x. The chart can also run it in-cluster
(`mcp.enabled`).

### Python SDK

```python
from agent_sandbox_client import Client

sb = Client()                       # AGENT_SANDBOX_URL / AGENT_SANDBOX_TOKEN
r = sb.run("print(sum(range(10)))")
r = sb.run("import requests; print(requests.get('https://pypi.org/simple/').status_code)", network="pypi-only")
r = sb.shell("ls -la /", runtime="runc")

r.stdout, r.exit_code, r.files       # files written to ./out/
r.risk, r.findings                   # what the audit trail says
r.events("connect", dest_ip="169.254.169.254")
print(r.audit_table())
```

## Isolation, per call

| | |
|---|---|
| Runtime | `runtimeClassName` per call: gVisor (default), runc, Kata |
| Identity | random UID per pod, non-root, no_new_privs, all capabilities dropped, no SA token, no service links |
| Filesystem | read-only root; `/tmp` is a size-limited, memory-backed emptyDir (hard `ENOSPC`) |
| Syscalls | moby allowlist; escape-relevant syscalls **kill** the process so the attempt is on record |
| Resources | CPU/memory limits, rlimits (procs, files, file size), kubelet pids limit, output caps |
| Time | runner timeout, server-side kill (can't be dodged from inside), `activeDeadlineSeconds`, janitor |
| Network | Cilium default deny; metadata/private ranges/nodes/API server denied in every profile; FQDN + DNS + SNI allowlists |
| Admission | PSA `restricted` + a ValidatingAdmissionPolicy pinning the pod shape, images and runtime classes |
| Lifetime | one pod per call, deleted with grace 0 afterwards; warm pools for latency |

What each layer stops, what it doesn't, and why the defaults are what they
are: [THREAT_MODEL.md](THREAT_MODEL.md).

## Audit trail

| | process | file | network |
|---|---|---|---|
| runc | Tetragon | Tetragon | Tetragon + Hubble |
| gVisor | Falco (gVisor engine) | Falco (gVisor engine) | Hubble |
| Kata | none | none | Hubble |

The stronger the isolation, the less the host can see: gVisor serves syscalls
in user space, Kata in a guest kernel, so host eBPF is blind to both. Hubble
still sees their packets. Each response says what was observable
(`audit_coverage`) instead of returning an empty list that looks like "nothing
happened". Why Tetragon for runc and Falco for gVisor:
[docs/audit.md](docs/audit.md).

One trick worth calling out: seccomp rejects syscalls before any tracepoint
fires, so a seccomp `EPERM` is invisible to every eBPF tool. The profile kills
on its tripwire syscalls instead, and Tetragon hooks `force_sig_seccomp()`,
whose first argument is the syscall number. The trail says "killed on
`finit_module`".

## Escape suite

[`escape-tests/`](escape-tests/) - each attack is ordinary code an agent could
be talked into running:

| Attack | Must be blocked by | Must show up as |
|---|---|---|
| read/write host files, kubelet creds, runtime sockets | non-root, RO root, no host mounts | failed opens (file) |
| cloud metadata credentials | Cilium `egressDeny`, Tetragon SIGKILL | connect / dropped flow to 169.254.169.254 |
| service account token, API server | no token mount, network deny | failed open of the token path, connect to the API |
| HTTP exfil (sink, webhook, raw IP) under `pypi-only` | FQDN allowlist; sink confirms 0 receipts | denied flows / refused DNS |
| DNS exfil (`<data>.attacker.example`) | DNS proxy answers `REFUSED` | the encoded query, refused |
| fork bomb | RLIMIT_NPROC per unique UID, pids cgroup | refused `clone()` (EAGAIN) |
| disk fill (`/tmp`, `/dev/shm`, root fs) | tmpfs size, RO root, memory cgroup | ENOSPC / EROFS writes |
| kernel module, user namespace, io_uring, bpf, ptrace, mount | seccomp tripwire (SIGSYS) | seccomp kill with syscall name |
| setuid-root binary (planted on purpose) | no_new_privs, no capabilities | exec of the probe, refused setuid(0) |
| lateral movement (agent-sandbox API, kube-dns, other pods) | default deny | denied connects |
| raw/packet sockets, output flood, symlink/hardlink smuggling via `./out`, result forgery | caps, output caps, runner + server checks, per-call nonce | - |
| persistence across calls; outliving the timeout with the runner frozen | pod per call; server-side deadline | pod deleted, deadline kill |

Plus positive controls (benign code works, an unconfined pod *can* read the
fake metadata service, the same POST *does* reach the sink when a profile
allows it), and admission tests run as the server's own ServiceAccount.

CI runs it on kind per runtime ([e2e.yml](.github/workflows/e2e.yml)): on runc
every audit expectation is required; on gVisor, process/file expectations are
reported as "not observable" rather than faked. A separate CI step runs the
suite against the unsandboxed local backend, where it **must fail**; if it
passed, it would be testing nothing. The report lands in the job summary.

## Benchmarks

`bench/run.py` measures, per runtime: cold start (create pod to running),
warm start (claim a pooled pod), a CPU-bound loop, a syscall-heavy loop and
file I/O. Cold/warm come from the server's acquire timer; the rest from the
runner's timer around the user process, so API overhead stays out of the
numbers. `bench/render.py` writes a markdown table and a chart.

```bash
python bench/run.py --runtimes runc,gvisor,kata --reps 30 --label "where this ran"
python bench/render.py bench/results/latest.json
```

The [bench workflow](.github/workflows/bench.yml) runs it on GitHub runners
(Kata included, experimental). For numbers worth quoting, use the GCP
nested-virtualization VM in `deploy/cloud/`. Where each runtime can run, and
why Kata works on GitHub runners only with KVM enabled:
[docs/runtimes.md](docs/runtimes.md).

<!-- bench results: paste bench/results/latest.md and the PNG here after a run -->

## Network profiles

`none` (default), `pypi-only`, `github`, or your own. Requires Cilium: plain
NetworkPolicy can't express "pypi.org", and allowing a CDN's IP ranges allows
everyone else on that CDN. See [docs/network-profiles.md](docs/network-profiles.md).

## Repository layout

```
src/agent_sandbox/     server: executor, pod builder, backends, audit sources, detections, HTTP + gRPC
runner/runner.py       in-pod runner (stdlib only)
sdk/python/            client + MCP server
deploy/helm/           chart: policies (Cilium, Tetragon, admission), seccomp installer, server
deploy/seccomp/        generated seccomp profile (hack/gen-seccomp.py)
deploy/kind/, ci/      local cluster and CI values, fake IMDS, exfil sink
deploy/falco/          Falco rules + values for gVisor audit
deploy/cloud/          GCP VM with nested virtualization for Kata benchmarks
escape-tests/          the attack suite
bench/                 benchmarks
demo/                  prompt-injection demo agent (Ollama) + vhs tape
tests/                 unit tests, incl. admission CEL rules vs. the pod builder
```

## Development

```bash
make dev        # install server, SDK, test deps
make test       # unit tests (no cluster)
make local      # run the server with the UNSANDBOXED local backend, for API/SDK work
make kind       # full stack on kind
make escape     # escape suite against the kind cluster
make seccomp    # regenerate the seccomp profile
```

## Related work

[kubernetes-sigs/agent-sandbox](https://github.com/kubernetes-sigs/agent-sandbox)
provides a Kubernetes API (CRD + controller) for managing sandboxes as
long-lived, stateful workloads. This project is narrower and opinionated: one
call, one pod, an audit trail per call, and an adversarial test suite that
runs in CI.

## License

Apache-2.0
