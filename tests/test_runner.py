"""The in-pod runner, exercised as a subprocess exactly like `kubectl exec` would."""

import base64
import json
import os
import subprocess
import sys
import tempfile
import time

import pytest

RUNNER = os.environ["AGENT_SANDBOX_LOCAL_RUNNER"]


def run(code, language="python", timeout=5, files=None, limits=None, stdin=None, raw_payload=None):
    payload = raw_payload or json.dumps({
        "v": 1, "nonce": "testnonce", "language": language, "code": code, "timeout": timeout, "files": files or {},
        # max_procs 0 by default: as a normal user, RLIMIT_NPROC counts all of
        # the developer's processes, so 128 would make every fork fail.
        "limits": {"max_procs": 0, **(limits or {})}, "stdin": base64.b64encode(stdin).decode() if stdin else None,
    }).encode()
    wd = os.path.join(tempfile.mkdtemp(), "work")
    t = time.monotonic()
    p = subprocess.run([sys.executable, RUNNER, "run", "--nbytes", str(len(payload)), "--workdir", wd],
                       input=payload, capture_output=True, timeout=60)
    out = p.stdout
    tag = b"AGENT-SANDBOX-RESULT-V1 testnonce " if raw_payload is None else b"AGENT-SANDBOX-RESULT-V1 - "
    i = out.find(tag)
    assert i >= 0, (out[-300:], p.stderr)
    header, _, body = out[i + len(tag):].partition(b"\n")
    res = json.loads(body[: int(header)])
    for k in ("stdout", "stderr"):
        if k in res:
            res[k] = base64.b64decode(res[k]).decode(errors="replace")
    res["_wall"] = time.monotonic() - t
    return res


def test_basic_python():
    r = run("print('hello')")
    assert r["exit_code"] == 0 and r["stdout"] == "hello\n" and not r["timed_out"]


def test_exit_code_and_stderr():
    r = run("import sys; sys.stderr.write('bad'); sys.exit(3)")
    assert r["exit_code"] == 3 and r["stderr"] == "bad"


def test_signal_reported():
    r = run("import os, signal; os.kill(os.getpid(), signal.SIGKILL)")
    assert r["signal"] == "SIGKILL" and r["exit_code"] == 137


def test_timeout_kills_process_group():
    r = run("import subprocess, time; subprocess.Popen(['sleep', '60']); time.sleep(60)", timeout=1)
    assert r["timed_out"] and r["_wall"] < 10


def test_background_child_does_not_hang_the_call():
    r = run("sleep 60 & echo started", language="bash", timeout=10)
    assert r["stdout"] == "started\n" and r["_wall"] < 5


def test_output_is_capped():
    r = run("print('x' * 5_000_000)", limits={"max_output_bytes": 1000})
    assert len(r["stdout"]) == 1000 and r["stdout_truncated"] and r["stdout_bytes"] > 5_000_000


def test_files_in_and_out():
    r = run("open('out/r.txt','w').write(open('in/a.txt').read().upper())",
            files={"in/a.txt": base64.b64encode(b"abc").decode()})
    assert base64.b64decode(r["output_files"]["r.txt"]) == b"ABC"


def test_symlinks_in_out_dir_are_not_followed():
    r = run("import os; os.symlink('/etc/passwd', 'out/passwd'); os.symlink('/etc', 'out/etc')")
    assert r["output_files"] == {}
    assert {s["path"] for s in r["skipped_outputs"]} == {"passwd"}


@pytest.mark.parametrize("bad", ["../escape", "/etc/x", "a/../../b", "", "a\\b"])
def test_path_traversal_refused(bad):
    r = run("print(1)", files={bad: "eA=="})
    assert "bad file path" in r["error"]


def test_stdin():
    r = run("import sys; print(sys.stdin.read()[::-1])", stdin=b"abc")
    assert r["stdout"] == "cba\n"


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores RLIMIT_NPROC")
def test_nproc_limit_applies():
    r = run("""
import os
n = 0
try:
    while n < 500:
        if os.fork() == 0:
            import time; time.sleep(5); os._exit(0)
        n += 1
except OSError as e:
    print('stopped', n, e.errno)
""", limits={"max_procs": 20}, timeout=20)
    # RLIMIT_NPROC counts every process of this UID on the machine, so on a dev
    # box it may trip immediately. In a pod the UID is unique, so it's per-pod.
    assert r["stdout"].startswith("stopped")


def test_runner_is_not_dumpable():
    # PR_SET_DUMPABLE=0 means same-UID code can't read the runner's /proc entries
    r = run("import os; print(open(f'/proc/{os.getppid()}/status').read())")
    status = r["stdout"]
    assert "python" in status  # sanity: we did read the parent's status
    # /proc/<pid>/environ of a non-dumpable process is root-owned, unreadable for us
    r = run("import os\ntry:\n    open(f'/proc/{os.getppid()}/environ').read(); print('readable')\nexcept OSError as e:\n    print('denied', e.errno)")
    if os.geteuid() != 0:
        assert r["stdout"].startswith("denied")


def test_bad_protocol_version():
    r = run(None, raw_payload=json.dumps({"v": 99}).encode())
    assert "protocol" in r["error"]


def test_unknown_language():
    r = run("x", language="cobol")
    assert "unsupported language" in r["error"]


def test_hardlinks_in_out_dir_are_refused():
    r = run("import os; open('secret','w').write('s'); os.link('secret', 'out/leak')")
    assert r["output_files"] == {} and r["skipped_outputs"][0]["reason"] == "hard link"


def test_forged_frame_without_nonce_is_ignored():
    from agent_sandbox.executor import parse_runner_output
    forged = b'AGENT-SANDBOX-RESULT-V1 - 15\n{"exit_code":0}\n'
    real = b'AGENT-SANDBOX-RESULT-V1 abc123 15\n{"exit_code":7}\n'
    assert parse_runner_output(forged + real + forged, "abc123") == {"exit_code": 7}
    assert parse_runner_output(forged, "abc123") is None
