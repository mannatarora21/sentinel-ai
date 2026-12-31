"""Build the web client and launch locally from a Python environment with requirements installed."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parent
os.chdir(root)
npm = shutil.which("npm")
if not npm:
    raise SystemExit("Install Node.js 24 and npm first.")
for args in (["ci", "--no-audit", "--no-fund"], ["run", "build"]):
    subprocess.run([npm, *args], cwd=root / "frontend", check=True)
if not (root / "sentinel.sqlite").exists() and not os.getenv("SENTINEL_DB"):
    print(
        "Create a local administrator named mannatarora21. Use 12–72 password bytes.",
        flush=True,
    )
    subprocess.run(
        [sys.executable, "-m", "backend.manage", "mannatarora21", "admin"], check=True
    )
    if input("Add synthetic example signals? [y/N] ").lower().strip() == "y":
        subprocess.run([sys.executable, "-m", "backend.manage", "examples"], check=True)
os.execl(
    sys.executable,
    sys.executable,
    "-m",
    "uvicorn",
    "backend.main:app",
    "--host",
    "127.0.0.1",
    "--port",
    "8000",
)
