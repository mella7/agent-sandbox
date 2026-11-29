"""Properties of the generated seccomp profile."""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / "deploy" / "seccomp" / "agent-sandbox.json"


def load():
    return json.loads(PROFILE.read_text())


def by_action(profile, with_args=False):
    out = {}
    for r in profile["syscalls"]:
        if "args" in r and not with_args:
            continue
        for n in r["names"]:
            out.setdefault(n, set()).add(r["action"])
    return out


def test_profile_is_regenerated_from_source():
    got = subprocess.run([sys.executable, str(ROOT / "hack" / "gen-seccomp.py"), str(ROOT / "hack" / "moby-default.json")],
                         capture_output=True, text=True, check=True).stdout
    assert json.loads(got) == load(), "run `make seccomp` and commit the result"


def test_chart_copy_matches():
    chart = ROOT / "deploy" / "helm" / "agent-sandbox" / "files" / "seccomp-profile.json"
    assert json.loads(chart.read_text()) == load()


def test_default_is_deny():
    assert load()["defaultAction"] == "SCMP_ACT_ERRNO"


def test_tripwires_kill_and_are_never_allowed():
    actions = by_action(load())
    for name in ["init_module", "finit_module", "unshare", "setns", "mount", "bpf", "io_uring_setup",
                 "ptrace", "open_by_handle_at", "userfaultfd", "keyctl", "kexec_load"]:
        assert actions.get(name) == {"SCMP_ACT_KILL_PROCESS"}, name


def test_no_capability_conditional_rules():
    for r in load()["syscalls"]:
        assert not r.get("includes", {}).get("caps")
        assert not r.get("excludes", {}).get("caps")


def test_everyday_syscalls_allowed():
    actions = by_action(load(), with_args=True)  # socket/clone are allowed through arg filters
    for name in ["read", "write", "openat", "execve", "socket", "connect", "mmap", "futex", "wait4", "pipe2",
                 "getrandom", "epoll_wait", "clone"]:
        assert "SCMP_ACT_ALLOW" in actions.get(name, set()), name


def test_clone_newuser_kills():
    rules = [r for r in load()["syscalls"] if r["names"] == ["clone"] and r["action"] == "SCMP_ACT_KILL_PROCESS"]
    assert rules and rules[0]["args"][0]["value"] == 0x10000000
