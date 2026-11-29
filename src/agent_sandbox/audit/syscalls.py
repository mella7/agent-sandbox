"""Syscall numbers for the syscalls our seccomp profile kills on.

force_sig_seccomp() only gives Tetragon the number, so we translate it here.
Only the tripwire set is listed; anything else is reported as "nr=<n>".
"""

X86_64 = {
    56: "clone", 101: "ptrace", 155: "pivot_root", 165: "mount", 166: "umount2", 167: "swapon",
    168: "swapoff", 169: "reboot", 172: "iopl", 173: "ioperm", 175: "init_module",
    176: "delete_module", 246: "kexec_load", 248: "add_key", 249: "request_key", 250: "keyctl",
    272: "unshare", 298: "perf_event_open", 304: "open_by_handle_at", 308: "setns",
    310: "process_vm_readv", 311: "process_vm_writev", 313: "finit_module", 320: "kexec_file_load",
    321: "bpf", 323: "userfaultfd", 425: "io_uring_setup", 426: "io_uring_enter",
    427: "io_uring_register", 428: "open_tree", 429: "move_mount", 430: "fsopen", 431: "fsconfig",
    432: "fsmount", 433: "fspick", 435: "clone3", 442: "mount_setattr", 161: "chroot", 163: "acct",
    164: "settimeofday", 179: "quotactl", 180: "nfsservctl", 212: "lookup_dcookie", 227: "clock_settime",
    312: "kcmp", 438: "pidfd_getfd", 443: "quotactl_fd",
}

AARCH64 = {
    39: "umount2", 40: "mount", 41: "pivot_root", 97: "unshare", 104: "kexec_load",
    105: "init_module", 106: "delete_module", 117: "ptrace", 142: "reboot", 217: "add_key",
    218: "request_key", 219: "keyctl", 224: "swapon", 225: "swapoff", 241: "perf_event_open",
    265: "open_by_handle_at", 268: "setns", 270: "process_vm_readv", 271: "process_vm_writev",
    273: "finit_module", 280: "bpf", 282: "userfaultfd", 294: "kexec_file_load",
    425: "io_uring_setup", 426: "io_uring_enter", 427: "io_uring_register", 428: "open_tree",
    429: "move_mount", 430: "fsopen", 431: "fsconfig", 432: "fsmount", 433: "fspick",
    435: "clone3", 442: "mount_setattr", 18: "lookup_dcookie", 51: "chroot", 60: "quotactl", 89: "acct",
    112: "clock_settime", 170: "settimeofday", 272: "kcmp", 438: "pidfd_getfd", 443: "quotactl_fd",
}


def syscall_name(nr: int, arch: str = "x86_64") -> str:
    table = AARCH64 if arch in ("aarch64", "arm64") else X86_64
    return table.get(nr, f"nr={nr}")
