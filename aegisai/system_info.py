"""Detect local PC hardware resources and recommend an appropriate Ollama model."""
from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import sys
import webbrowser
from pathlib import Path


def get_ram_gb() -> float | None:
    """Return total physical RAM in GB (cross-platform, stdlib only)."""
    try:
        if sys.platform == "win32":
            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                return round(stat.ullTotalPhys / (1024 ** 3), 1)
        elif sys.platform == "darwin":
            out = subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True, timeout=3)
            return round(int(out.strip()) / (1024 ** 3), 1)
        else:
            meminfo = Path("/proc/meminfo").read_text(encoding="utf-8")
            for line in meminfo.splitlines():
                if line.startswith("MemTotal:"):
                    kb = int(line.split()[1])
                    return round(kb / (1024 ** 2), 1)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    return None


def recommend_for_pc() -> dict:
    """Inspect RAM, CPU count, and Ollama CLI availability to suggest the best model."""
    ram_gb = get_ram_gb()
    cpus = os.cpu_count() or 1
    cli_path = shutil.which("ollama")

    if ram_gb is not None and ram_gb < 8.0:
        rec = "llama3.2:3b"
        reason = f"{ram_gb} GB RAM detected — lightweight 3B model (~2 GB) fits comfortably."
    elif ram_gb is not None and ram_gb >= 15.5:
        rec = "llama3.1:8b"
        reason = f"{ram_gb} GB RAM detected — 8B model (~4.9 GB) gives strong reasoning."
    else:
        rec = "qwen2.5:7b"
        ram_txt = f"{ram_gb} GB RAM" if ram_gb is not None else "standard RAM"
        reason = f"{ram_txt} detected — 7B model (~4.7 GB) is the best speed/quality balance."

    return {
        "ram_gb": ram_gb,
        "cpus": cpus,
        "ollama_installed": bool(cli_path),
        "recommended_model": rec,
        "reason": reason,
    }


def start_ollama_daemon() -> dict:
    """Try starting `ollama serve` in the background if the CLI is installed."""
    cli = shutil.which("ollama")
    if not cli:
        return {"started": False, "error": "Ollama CLI not found. Please install it from https://ollama.com/download."}
    kwargs: dict = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "stdin": subprocess.DEVNULL}
    if sys.platform == "win32":
        kwargs["creationflags"] = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    try:
        subprocess.Popen([cli, "serve"], **kwargs)
        return {"started": True}
    except OSError as exc:
        return {"started": False, "error": str(exc)}


def open_ollama_download() -> dict:
    """Open the official Ollama download page in the user's default browser."""
    ok = webbrowser.open("https://ollama.com/download")
    return {"opened": bool(ok), "url": "https://ollama.com/download"}
