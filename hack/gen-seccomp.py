#!/usr/bin/env python3
"""Generate deploy/seccomp/agent-sandbox.json from moby's default profile.

Start from moby's allowlist (what Docker and containerd's RuntimeDefault are
based on), then:

  1. drop every rule that only applies when the container holds a capability
     (sandbox pods drop ALL, so those rules never match anyway, and leaving
     them out keeps the profile honest about what is reachable),
  2. take the "tripwire" syscalls out of the allowlist entirely,
  3. add an explicit SCMP_ACT_KILL_PROCESS rule for them.

Why kill instead of the default EPERM: an EPERM is invisible to every audit
tool, because seccomp rejects the call before any syscall tracepoint or kprobe
fires. A kill goes through force_sig_seccomp(), which Tetragon hooks (see
tracingpolicies), so the audit trail records exactly which syscall was tried.
Ordinary code never calls these, so nothing legitimate gets killed.

    python3 hack/gen-seccomp.py moby-default.json > deploy/seccomp/agent-sandbox.json
"""

import json
import sys

TRIPWIRE = sorted({
    # kernel modules and kexec
    "init_module", "finit_module", "delete_module", "kexec_load", "kexec_file_load",
    # namespaces and mounts: the building blocks of most container escapes
    "unshare", "setns", "mount", "umount", "umount2", "pivot_root", "chroot",
    "open_tree", "move_mount", "fsopen", "fsconfig", "fsmount", "fspick", "mount_setattr",
    # kernel attack surface with a long exploit history
    "bpf", "io_uring_setup", "io_uring_enter", "io_uring_register", "userfaultfd",
    "perf_event_open", "keyctl", "add_key", "request_key",
    # host file handles (CVE-2014 "shocker"), raw I/O, reboot, swap
    "open_by_handle_at", "iopl", "ioperm", "reboot", "swapon", "swapoff",
    # poking at other processes
    "ptrace", "process_vm_readv", "process_vm_writev", "kcmp", "pidfd_getfd",
    # clock and accounting
    "settimeofday", "clock_settime", "acct", "lookup_dcookie", "quotactl", "quotactl_fd", "nfsservctl",
})

CLONE_NEWUSER = 0x10000000


def main(src: str) -> None:
    moby = json.load(open(src))
    rules = []
    for rule in moby["syscalls"]:
        inc = rule.get("includes", {})
        exc = rule.get("excludes", {})
        if inc.get("caps"):
            continue  # needs a capability we never grant
        names = [n for n in rule["names"] if n not in TRIPWIRE]
        if not names:
            continue
        r = dict(rule, names=names)
        if exc.get("caps"):
            # "allow unless CAP_X" rules: we have no caps, so they always apply
            r = {k: v for k, v in r.items() if k != "excludes"}
            if exc.get("arches"):
                r["excludes"] = {"arches": exc["arches"]}
        rules.append(r)

    rules.append({
        "names": TRIPWIRE,
        "action": "SCMP_ACT_KILL_PROCESS",
        "comment": "agent-sandbox tripwire: killed (not EPERM) so Tetragon records the attempt",
    })
    # clone() itself must stay allowed, but creating a user namespace with it
    # is the usual first step of an unprivileged kernel exploit.
    rules.append({
        "names": ["clone"],
        "action": "SCMP_ACT_KILL_PROCESS",
        "args": [{"index": 0, "value": CLONE_NEWUSER, "valueTwo": CLONE_NEWUSER, "op": "SCMP_CMP_MASKED_EQ"}],
        "excludes": {"arches": ["s390", "s390x"]},
        "comment": "clone(CLONE_NEWUSER)",
    })

    profile = {
        "defaultAction": "SCMP_ACT_ERRNO",
        "defaultErrnoRet": 1,
        "archMap": moby["archMap"],
        "syscalls": rules,
    }
    json.dump(profile, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "moby-default.json")
