"""Build a standalone AegisAI desktop executable using PyInstaller."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SEP = ";" if os.name == "nt" else ":"


def main() -> int:
    entry = ROOT / "aegisai" / "app_entry.py"
    ui_dir = ROOT / "aegisai" / "ui"
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--windowed",
        "--onefile",
        "--name",
        "AegisAI",
        "--add-data",
        f"{ui_dir}{SEP}aegisai/ui",
        str(entry),
    ]
    print("Running:", " ".join(cmd))
    return subprocess.call(cmd, cwd=ROOT)


if __name__ == "__main__":
    raise SystemExit(main())
