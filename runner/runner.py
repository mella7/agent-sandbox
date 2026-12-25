#!/usr/bin/env python3
"""agent-sandbox in-pod runner.

Lives in the sandbox image at /opt/agent-sandbox/runner.py and has two modes:

  idle             PID 1 of the sandbox container. Reaps orphans and waits.
  run --nbytes N   Started by the control plane through `kubectl exec`.
                   Reads exactly N bytes of JSON from stdin, runs the code,
                   prints one framed JSON result on stdout and exits.

Standard library only, so it works in any image that ships python3.

Everything this process reports is untrusted: the user code runs as the same
UID and can kill or stop it. The control plane treats the result as "what the
code claims" and relies on the out-of-band audit trail (Tetragon / Falco /
Hubble) and its own deadlines for anything security relevant.
"""

import base64
import ctypes
import json
import os
import resource
import select
import signal
import stat
import subprocess
import sys
import time

PROTOCOL_VERSION = 1
RESULT_MARKER = b"AGENT-SANDBOX-RESULT-V1 "
PR_SET_DUMPABLE = 4

LANGUAGES = {
    "python": ("main.py", ["python3", "main.py"]),
    "bash": ("main.sh", ["bash", "main.sh"]),
    "shell": ("main.sh", ["bash", "main.sh"]),
    "sh": ("main.sh", ["sh", "main.sh"]),
    "node": ("main.js", ["node", "main.js"]),
}

DEFAULT_LIMITS = {
    "max_output_bytes": 1 << 20,
    "max_procs": 128,
    "max_open_files": 1024,
    "max_file_size": 64 << 20,
    "max_output_files": 64,
    "max_output_files_bytes": 8 << 20,
}


def make_undumpable():
    """Stop same-UID code from ptracing us or opening /proc/<pid>/{fd,mem,environ,root}."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
    except Exception:
        pass


# ---------------------------------------------------------------- idle mode

def cmd_idle():
    make_undumpable()

    def reap(_signum, _frame):
        while True:
            try:
                pid, _ = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return
            if pid == 0:
                return

    signal.signal(signal.SIGCHLD, reap)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    signal.signal(signal.SIGINT, lambda *_: sys.exit(0))
    while True:
        signal.pause()


# ----------------------------------------------------------------- run mode

class PayloadError(Exception):
    pass


def read_exact(stream, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = stream.read(n - len(buf))
        if not chunk:
            raise PayloadError("stdin closed after %d of %d bytes" % (len(buf), n))
        buf.extend(chunk)
    return bytes(buf)


def safe_join(root, rel):
    """Join a user supplied relative path under root, refusing anything that escapes."""
    if not rel or "\x00" in rel or rel.startswith("/") or "\\" in rel:
        raise PayloadError("bad file path: %r" % rel)
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        raise PayloadError("bad file path: %r" % rel)
    path = os.path.join(root, *parts)
    if os.path.commonpath([os.path.realpath(root), os.path.realpath(os.path.dirname(path))]) != os.path.realpath(root):
        raise PayloadError("bad file path: %r" % rel)
    return path


def read_oom_kills():
    """cgroup v2 oom_kill counter for our own cgroup, or None when unavailable."""
    try:
        with open("/sys/fs/cgroup/memory.events") as f:
            for line in f:
                key, _, val = line.partition(" ")
                if key == "oom_kill":
                    return int(val)
    except (OSError, ValueError):
        return None
    return None


def set_child_limits(limits):
    def apply():
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        n = int(limits["max_procs"])
        # RLIMIT_NPROC counts every process of the UID on the machine. In a
        # pod the UID is unique, so it works as a per-pod limit. 0 = leave it
        # alone (the local dev backend runs as the developer's own UID).
        if n > 0:
            resource.setrlimit(resource.RLIMIT_NPROC, (n, n))
        n = int(limits["max_open_files"])
        resource.setrlimit(resource.RLIMIT_NOFILE, (n, n))
        n = int(limits["max_file_size"])
        resource.setrlimit(resource.RLIMIT_FSIZE, (n, n))
        os.umask(0o077)
    return apply


class CappedBuffer:
    def __init__(self, cap):
        self.cap = cap
        self.data = bytearray()
        self.total = 0

    def feed(self, chunk):
        self.total += len(chunk)
        room = self.cap - len(self.data)
        if room > 0:
            self.data.extend(chunk[:room])

    @property
    def truncated(self):
        return self.total > len(self.data)


def pump(proc, stdin_bytes, deadline, cap):
    """Shuttle stdin/stdout/stderr without letting a chatty child block or exhaust us."""
    out, err = CappedBuffer(cap), CappedBuffer(cap)
    fds = {proc.stdout.fileno(): out, proc.stderr.fileno(): err}
    for fd in fds:
        os.set_blocking(fd, False)
    pending_in = stdin_bytes
    in_fd = proc.stdin.fileno() if proc.stdin else None
    if in_fd is not None:
        os.set_blocking(in_fd, False)
        if not pending_in:
            proc.stdin.close()
            in_fd = None
    timed_out = False
    exited_at = None

    while fds:
        now = time.monotonic()
        if now >= deadline:
            timed_out = proc.poll() is None
            break
        if proc.poll() is not None:
            # Child is gone. Leftover background processes may still hold the
            # pipes open, so only drain for a short grace window.
            if exited_at is None:
                exited_at = now
            elif now - exited_at > 0.25:
                break
        wlist = [in_fd] if in_fd is not None else []
        try:
            r, w, _ = select.select(list(fds), wlist, [], 0.05)
        except InterruptedError:
            continue
        for fd in r:
            try:
                chunk = os.read(fd, 65536)
            except BlockingIOError:
                continue
            except OSError:
                chunk = b""
            if chunk:
                fds[fd].feed(chunk)
            else:
                del fds[fd]
        if w:
            try:
                n = os.write(in_fd, pending_in[:65536])
                pending_in = pending_in[n:]
            except (BrokenPipeError, OSError):
                pending_in = b""
            if not pending_in:
                proc.stdin.close()
                in_fd = None
    return out, err, timed_out


def kill_group(pgid):
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def collect_outputs(out_dir, limits):
    files, skipped = {}, []
    total = 0
    max_files = int(limits["max_output_files"])
    max_bytes = int(limits["max_output_files_bytes"])
    if not os.path.isdir(out_dir) or os.path.islink(out_dir):
        return files, skipped
    for dirpath, dirnames, filenames in os.walk(out_dir, followlinks=False):
        dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, out_dir)
            try:
                st = os.lstat(full)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                skipped.append({"path": rel, "reason": "not a regular file"})
                continue
            if st.st_nlink > 1:
                # a hard link can point at a file outside ./out
                skipped.append({"path": rel, "reason": "hard link"})
                continue
            if len(files) >= max_files:
                skipped.append({"path": rel, "reason": "too many output files"})
                continue
            if total + st.st_size > max_bytes:
                skipped.append({"path": rel, "reason": "output size limit"})
                continue
            try:
                # O_NOFOLLOW so a symlink swapped in after lstat is refused.
                fd = os.open(full, os.O_RDONLY | os.O_NOFOLLOW)
                with os.fdopen(fd, "rb") as f:
                    data = f.read(max_bytes - total + 1)
            except OSError as e:
                skipped.append({"path": rel, "reason": "unreadable: %s" % e.strerror})
                continue
            total += len(data)
            files[rel] = base64.b64encode(data).decode("ascii")
    return files, skipped


def run_payload(payload, workdir):
    t_setup = time.monotonic()
    if payload.get("v") != PROTOCOL_VERSION:
        raise PayloadError("unsupported protocol version %r" % payload.get("v"))
    language = payload.get("language", "python")
    if language not in LANGUAGES:
        raise PayloadError("unsupported language %r" % language)
    limits = dict(DEFAULT_LIMITS)
    limits.update(payload.get("limits") or {})
    timeout = float(payload.get("timeout", 30))

    os.makedirs(workdir, mode=0o700, exist_ok=True)
    out_dir = os.path.join(workdir, "out")
    # In a session the working directory persists between calls; ./out does
    # not, so each call returns only what it wrote.
    if os.path.lexists(out_dir):
        if os.path.islink(out_dir) or not os.path.isdir(out_dir):
            os.unlink(out_dir)
        else:
            import shutil
            shutil.rmtree(out_dir, ignore_errors=True)
    os.makedirs(out_dir, mode=0o700, exist_ok=True)
    home = os.path.join(os.path.dirname(workdir.rstrip("/")) or "/tmp", "home")
    os.makedirs(home, mode=0o700, exist_ok=True)

    for rel, b64 in (payload.get("files") or {}).items():
        path = safe_join(workdir, rel)
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        with open(path, "wb") as f:
            f.write(base64.b64decode(b64, validate=True))

    filename, argv = LANGUAGES[language]
    with open(os.path.join(workdir, filename), "w", encoding="utf-8") as f:
        f.write(payload.get("code", ""))

    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": home,
        "TMPDIR": os.path.dirname(workdir.rstrip("/")) or "/tmp",
        "LANG": "C.UTF-8",
        "USER": "sandbox",
        "PYTHONUNBUFFERED": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "AGENT_SANDBOX_OUTPUT_DIR": out_dir,
    }
    env.update(payload.get("env") or {})
    stdin_bytes = base64.b64decode(payload["stdin"]) if payload.get("stdin") else b""

    oom_before = read_oom_kills()
    t_start = time.monotonic()
    proc = subprocess.Popen(
        argv,
        cwd=workdir,
        env=env,
        stdin=subprocess.PIPE if stdin_bytes else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        close_fds=True,
        preexec_fn=set_child_limits(limits),
    )
    out, err, timed_out = pump(proc, stdin_bytes, t_start + timeout, int(limits["max_output_bytes"]))
    kill_group(proc.pid)
    rc = proc.wait()
    exec_ms = (time.monotonic() - t_start) * 1000
    oom_after = read_oom_kills()

    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    files, skipped = collect_outputs(out_dir, limits)
    sig = -rc if rc < 0 else None
    return {
        "v": PROTOCOL_VERSION,
        "exit_code": rc if rc >= 0 else 128 + (-rc),
        "signal": signal.Signals(sig).name if sig else None,
        "timed_out": timed_out,
        "oom_killed": bool(oom_before is not None and oom_after is not None and oom_after > oom_before),
        "stdout": base64.b64encode(bytes(out.data)).decode("ascii"),
        "stderr": base64.b64encode(bytes(err.data)).decode("ascii"),
        "stdout_truncated": out.truncated,
        "stderr_truncated": err.truncated,
        "stdout_bytes": out.total,
        "stderr_bytes": err.total,
        "output_files": files,
        "skipped_outputs": skipped,
        "timings": {
            "setup_ms": round((t_start - t_setup) * 1000, 2),
            "exec_ms": round(exec_ms, 2),
        },
        "usage": {
            "user_cpu_s": round(usage.ru_utime, 4),
            "system_cpu_s": round(usage.ru_stime, 4),
            "max_rss_kb": usage.ru_maxrss,
        },
    }


def emit(result, nonce):
    # The nonce arrives on stdin, which user code never sees. A frame without
    # it (a forgery appended by a leftover process) is ignored by the server.
    body = json.dumps(result, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    sys.stdout.buffer.write(RESULT_MARKER + nonce.encode("ascii") + b" " + str(len(body)).encode() + b"\n" + body + b"\n")
    sys.stdout.buffer.flush()


def sweep():
    """Kill every process this UID can signal, except PID 1 and ourselves.

    Used between session calls so a daemon started by one call can't keep
    running into the next. kill(-1) spares the caller and the namespace's
    init, so the idle runner and this process survive. Only safe inside the
    sandbox pod, where every process of this UID belongs to the sandbox.
    """
    try:
        os.kill(-1, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def cmd_run(argv):
    make_undumpable()
    nbytes, workdir, do_sweep = None, "/tmp/work", False
    it = iter(argv)
    for a in it:
        if a == "--nbytes":
            nbytes = int(next(it))
        elif a == "--workdir":
            workdir = next(it)
        elif a == "--sweep":
            do_sweep = True
    nonce = "-"
    try:
        if nbytes is None or nbytes <= 0 or nbytes > 64 << 20:
            raise PayloadError("missing or invalid --nbytes")
        payload = json.loads(read_exact(sys.stdin.buffer, nbytes))
        nonce = str(payload.pop("nonce", "-"))
        if not nonce.isalnum():
            nonce = "-"
        result = run_payload(payload, workdir)
    except PayloadError as e:
        result = {"v": PROTOCOL_VERSION, "error": str(e)}
    except Exception as e:  # report instead of dying silently
        result = {"v": PROTOCOL_VERSION, "error": "runner failure: %s: %s" % (type(e).__name__, e)}
    emit(result, nonce)
    if do_sweep:
        sweep()


def main():
    if len(sys.argv) < 2:
        sys.stderr.write("usage: runner.py idle | run --nbytes N [--workdir DIR]\n")
        return 2
    if sys.argv[1] == "idle":
        cmd_idle()
    elif sys.argv[1] == "run":
        cmd_run(sys.argv[2:])
    else:
        sys.stderr.write("unknown mode %r\n" % sys.argv[1])
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
