# Runtimes: where each one runs

| Runtime | Isolation | Needs | kind on a laptop | GitHub-hosted runner | Cloud VM |
|---|---|---|---|---|---|
| runc | namespaces + cgroups + seccomp, shared host kernel | nothing | yes | yes | yes |
| gVisor | user-space kernel (Sentry) between the app and the host | nothing extra with the `systrap` platform | yes | yes (CI default) | yes |
| Kata | micro-VM per pod, guest kernel | `/dev/kvm` + `vhost_vsock` on the node | only on a Linux host with KVM | yes, with KVM enabled (experimental job) | yes, with nested virtualization |
| urunc | unikernel per pod | KVM for the qemu/firecracker monitors | see below | not set up | not set up |

## gVisor

`hack/kind-up.sh` downloads `runsc` and the containerd shim into every kind
node, with checksums, and kind's `containerdConfigPatches` register the
`runsc` handler. Two settings in `deploy/kind/runsc.toml` matter:

- `platform = "systrap"`: works without hardware virtualization, so it runs on
  GitHub runners and inside kind's node containers. On bare metal or a VM with
  nested virtualization, the `kvm` platform is faster for syscall-heavy code.
- `oci-seccomp = "true"`: without it, runsc ignores the pod's seccomp profile
  (it still filters its own host syscalls). With it, the tripwire profile also
  applies inside the sandbox.

## Kata on GitHub runners: yes, with caveats

GitHub's standard Linux runners expose `/dev/kvm`. GitHub enabled hardware
acceleration on them for the Android emulator, and the runner user needs a
udev rule to open the device. The workflows add that rule before installing
Kata. Since `kind` nodes are privileged containers, they see `/dev/kvm` from
the runner without extra mounts. `kata-deploy` installs Kata into the nodes
and creates the `kata-qemu` RuntimeClass.

Caveats:

- It is nested virtualization (the runner is itself an Azure VM, and standard
  runners now run on multi-cloud compute). KVM availability should be
  checked in the job, not assumed, which is what the workflow does.
- Kata inside kind is the least travelled path in this repo, so the Kata jobs
  are `continue-on-error` until they have a track record.
- Numbers from a 4-vCPU shared runner running a VM inside a container inside a
  VM are fine for "did it work" and for relative order on the same run, not
  for absolute latency.

## Benchmarks worth quoting: a cloud VM

`deploy/cloud/gcp-nested-virt/` is a small Terraform config for a GCP
`n2-standard-8` with nested virtualization, SMT off and a Spot price. It runs
the exact same `hack/kind-up.sh`; the VM only adds `/dev/kvm` and dedicated
cores. Default zone is `europe-west6-a` (Zürich).

```bash
cd deploy/cloud/gcp-nested-virt
terraform init && terraform apply -var project=<project>
gcloud compute ssh agent-sandbox-bench --zone europe-west6-a
cd /opt/agent-sandbox && sudo KATA=1 VALUES=deploy/ci/values-bench.yaml ./hack/kind-up.sh
python3 bench/run.py --runtimes runc,gvisor,kata --reps 30 --label "GCP n2-standard-8, nested virt"
terraform destroy
```

For the most honest Kata numbers, use bare metal (no nested virtualization).
On AWS that means a `.metal` instance.

## urunc

urunc runs unikernels as Kubernetes pods. It's an interesting fit for the
"tiny, fast, single-purpose" end of sandboxing, but not for this service's
execution model as built:

- agent-sandbox runs code by `exec`-ing the runner into an idle container.
  A unikernel has no shell, no second process and no `exec`.
- The workload has to be built into the unikernel image (e.g. a Unikraft
  Python app), so "run this arbitrary snippet with these files" needs a
  different delivery path: code baked into a per-call image, or passed as
  boot arguments / an initrd.
- The qemu and firecracker monitors need KVM.

A realistic first step is a cold-start-only comparison: a prebuilt Unikraft
Python unikernel that runs a fixed script, launched through a `urunc`
RuntimeClass, timing pod creation to completion with `kubectl` next to the
same measurement for the other runtimes. It can't go through `bench/run.py`
as is, because every benchmark there executes code via `exec` into the pod.
It's left out of the default matrix rather than shipping a benchmark that
hasn't been run.
