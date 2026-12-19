"""Native desktop window launcher using pywebview + the local AegisAI server."""
from __future__ import annotations

import shutil
from pathlib import Path

from aegisai.server import serve_background

COMPOSE_GLOBS = ("*.yml", "*.yaml", "Dockerfile*", ".env*", ".gitignore")


class DesktopBridge:
    """JS-to-Python bridge exposed to the pywebview window as window.pywebview.api."""

    def __init__(self, base_url: str = "") -> None:
        self._window = None
        self._base_url = base_url
        self._watched_path: Path | None = None
        self._watched_mtime: float = 0.0

    def attach(self, window) -> None:
        self._window = window

    def open_ai_window(self) -> dict:
        """Open the dedicated AegisAI Assistant in its own native desktop window."""
        import webview

        if not self._base_url:
            return {"opened": False}
        webview.create_window(
            "AegisAI — AI Assistant",
            f"{self._base_url}/ai",
            js_api=self,
            width=920,
            height=780,
            min_size=(680, 540),
        )
        return {"opened": True}

    def open_and_watch(self) -> dict | None:
        """Open a native file dialog for a Compose file or Dockerfile and start watching it."""
        import webview

        if not self._window:
            return None
        chosen = self._window.create_file_dialog(
            webview.OPEN_DIALOG,
            file_types=("Compose / Dockerfile (*.yml;*.yaml;Dockerfile*)", "All files (*.*)"),
        )
        if not chosen:
            return None
        target = Path(chosen[0])
        if not target.is_file():
            return None
        self._watched_path = target
        self._watched_mtime = target.stat().st_mtime
        return {
            "path": str(target),
            "name": target.name,
            "content": target.read_text(encoding="utf-8"),
            "mtime": self._watched_mtime,
        }

    def poll_watched(self) -> dict:
        """Return updated content if the watched file changed on disk."""
        if not self._watched_path or not self._watched_path.is_file():
            return {"watching": False, "changed": False}
        mtime = self._watched_path.stat().st_mtime
        if mtime != self._watched_mtime:
            self._watched_mtime = mtime
            return {
                "watching": True,
                "changed": True,
                "name": self._watched_path.name,
                "content": self._watched_path.read_text(encoding="utf-8"),
            }
        return {"watching": True, "changed": False}

    def stop_watch(self) -> dict:
        self._watched_path = None
        self._watched_mtime = 0.0
        return {"watching": False}

    def pick_folder(self) -> dict | None:
        """Open a native folder picker and collect Compose files inside it."""
        import webview

        if not self._window:
            return None
        chosen = self._window.create_file_dialog(webview.FOLDER_DIALOG)
        if not chosen:
            return None
        root = Path(chosen[0])
        files: list[dict[str, str]] = []
        seen: set[Path] = set()
        for pattern in COMPOSE_GLOBS:
            for path in root.rglob(pattern):
                if path in seen or not path.is_file():
                    continue
                if any(part in {"node_modules", ".git", ".venv", "venv"} for part in path.parts):
                    continue
                seen.add(path)
                try:
                    files.append({"path": str(path.relative_to(root)), "content": path.read_text(encoding="utf-8")})
                except OSError:
                    continue
                if len(files) >= 50:
                    break
        return {"root": str(root), "files": files}

    def save_hardened(self, yaml_text: str, suggested_name: str = "docker-compose.hardened.yml") -> dict:
        """Save hardened YAML via a native Save dialog, creating a .bak if overwriting an existing file."""
        import webview

        if not self._window:
            return {"saved": False}
        chosen = self._window.create_file_dialog(
            webview.SAVE_DIALOG,
            save_filename=suggested_name,
            file_types=("YAML files (*.yml;*.yaml)",),
        )
        if not chosen:
            return {"saved": False}
        target = Path(chosen if isinstance(chosen, str) else chosen[0])
        backup = None
        if target.exists():
            backup_path = target.with_suffix(target.suffix + ".bak")
            shutil.copy2(target, backup_path)
            backup = str(backup_path)
        target.write_text(yaml_text, encoding="utf-8")
        return {"saved": True, "path": str(target), "backup": backup}


def launch() -> None:
    """Start the local server and open AegisAI in a native desktop window."""
    try:
        import webview
    except ImportError as exc:
        raise RuntimeError(
            'Desktop mode requires pywebview. Install it with: pip install -e ".[desktop]"'
        ) from exc

    httpd, url = serve_background("127.0.0.1", 0)
    bridge = DesktopBridge(base_url=url)
    try:
        window = webview.create_window(
            "AegisAI — Container Security Auditor",
            url,
            js_api=bridge,
            width=1160,
            height=840,
            min_size=(840, 620),
        )
        bridge.attach(window)
        webview.start()
    finally:
        httpd.shutdown()
        httpd.server_close()
