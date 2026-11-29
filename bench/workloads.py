"""Benchmark workloads. Each one is plain code sent through the normal API."""

from dataclasses import dataclass


@dataclass
class Workload:
    id: str
    title: str
    code: str
    metric: str  # which timing to report: acquire_ms | total_ms | in_pod_exec_ms
    warm: bool | None
    unit: str = "ms"
    note: str = ""


NOOP = "pass"

CPU = """
import hashlib
h = b"agent-sandbox"
for _ in range(400_000):
    h = hashlib.sha256(h).digest()
print(h.hex()[:16])
"""

SYSCALLS = """
import os
for _ in range(200_000):
    os.stat("/tmp")
    os.getppid()
print("ok")
"""

FILE_IO = """
import os
chunk = os.urandom(1 << 16)
with open("/tmp/big", "wb") as f:
    for _ in range(512):          # 32 MiB sequential write
        f.write(chunk)
    f.flush(); os.fsync(f.fileno())
with open("/tmp/big", "rb") as f:
    while f.read(1 << 20):
        pass
os.remove("/tmp/big")
os.makedirs("/tmp/small", exist_ok=True)
for i in range(2000):             # metadata-heavy: create, stat, delete
    p = f"/tmp/small/{i}"
    with open(p, "w") as f:
        f.write("x")
    os.stat(p)
    os.remove(p)
print("ok")
"""

WORKLOADS = [
    Workload("cold_start", "Cold start (new pod to running)", NOOP, "acquire_ms", warm=False,
             note="schedule + sandbox creation + container start"),
    Workload("warm_start", "Warm start (claim a pooled pod)", NOOP, "acquire_ms", warm=True,
             note="needs a warm pool for the runtime"),
    Workload("cpu", "CPU-bound (400k SHA-256)", CPU, "in_pod_exec_ms", warm=None),
    Workload("syscalls", "Syscall-heavy (400k stat/getppid)", SYSCALLS, "in_pod_exec_ms", warm=None),
    Workload("file_io", "File I/O (32 MiB + 2k small files)", FILE_IO, "in_pod_exec_ms", warm=None),
]
