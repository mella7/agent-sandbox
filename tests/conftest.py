import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "sdk" / "python"))
os.environ.setdefault("AGENT_SANDBOX_LOCAL_RUNNER", str(ROOT / "runner" / "runner.py"))
