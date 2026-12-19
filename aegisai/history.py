"""Local SQLite scan history (stores scores, counts, and finding IDs — never secrets)."""
from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


def _db_path() -> Path:
    custom = os.environ.get("AEGISAI_DB")
    path = Path(custom) if custom else Path.home() / ".aegisai" / "history.db"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


@contextmanager
def _connect() -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(_db_path(), timeout=5)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                source TEXT NOT NULL,
                services INTEGER NOT NULL,
                score INTEGER NOT NULL,
                grade TEXT NOT NULL,
                counts_json TEXT NOT NULL,
                finding_ids_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ai_cache (
                cache_key TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                analysis_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS container_metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                name TEXT NOT NULL,
                cpu_pct REAL NOT NULL,
                mem_mb REAL NOT NULL,
                net_rx_mb REAL NOT NULL,
                net_tx_mb REAL NOT NULL,
                pids INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS chat_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                role TEXT NOT NULL,
                content TEXT NOT NULL,
                yaml_snippet TEXT NOT NULL DEFAULT ''
            )
            """
        )
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def record_scan(source: str, services: int, risk: dict, counts: dict, finding_ids: list[str]) -> int:
    """Persist a scan summary to local SQLite history and return its row id."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO scans (created_at, source, services, score, grade, counts_json, finding_ids_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now,
                source[:240],
                int(services),
                int(risk.get("score", 0)),
                str(risk.get("grade", "?")),
                json.dumps(counts),
                json.dumps(finding_ids),
            ),
        )
        return int(cur.lastrowid)


def list_history(limit: int = 20) -> list[dict]:
    """Return the most recent scans, newest first."""
    with _connect() as conn:
        rows = conn.execute(
            "SELECT id, created_at, source, services, score, grade, counts_json, finding_ids_json "
            "FROM scans ORDER BY id DESC LIMIT ?",
            (max(1, min(limit, 100)),),
        ).fetchall()
    return [
        {
            "id": r["id"],
            "created_at": r["created_at"],
            "source": r["source"],
            "services": r["services"],
            "score": r["score"],
            "grade": r["grade"],
            "counts": json.loads(r["counts_json"]),
            "finding_ids": json.loads(r["finding_ids_json"]),
        }
        for r in rows
    ]


def clear_history() -> None:
    """Delete all saved scan history entries."""
    with _connect() as conn:
        conn.execute("DELETE FROM scans")


def get_cached_ai(cache_key: str) -> str | None:
    """Return cached AIAnalysis JSON for a redacted payload hash, if present."""
    with _connect() as conn:
        row = conn.execute("SELECT analysis_json FROM ai_cache WHERE cache_key = ?", (cache_key,)).fetchone()
    return str(row["analysis_json"]) if row else None


def set_cached_ai(cache_key: str, analysis_json: str) -> None:
    """Store AIAnalysis JSON in the local semantic cache."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _connect() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO ai_cache (cache_key, created_at, analysis_json) VALUES (?, ?, ?)",
            (cache_key, now, analysis_json),
        )


def record_container_metric(m: dict) -> None:
    """Record a single container's resource/network debit snapshot."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO container_metrics (created_at, name, cpu_pct, mem_mb, net_rx_mb, net_tx_mb, pids)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now,
                str(m["name"]),
                float(m.get("cpu_pct", 0.0)),
                float(m.get("mem_mb", 0.0)),
                float(m.get("net_rx_mb", 0.0)),
                float(m.get("net_tx_mb", 0.0)),
                int(m.get("pids", 0)),
            ),
        )


def list_container_metrics(name: str, limit: int = 30) -> list[dict]:
    """Return recent resource/debit snapshots for a container, newest first."""
    with _connect() as conn:
        rows = conn.execute(
            "SELECT created_at, cpu_pct, mem_mb, net_rx_mb, net_tx_mb, pids "
            "FROM container_metrics WHERE name = ? ORDER BY id DESC LIMIT ?",
            (name, max(1, min(limit, 200))),
        ).fetchall()
    return [dict(r) for r in rows]


def add_chat_message(role: str, content: str, yaml_snippet: str = "") -> int:
    """Persist one chat message (user or assistant) to SQLite history."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _connect() as conn:
        cur = conn.execute(
            "INSERT INTO chat_messages (created_at, role, content, yaml_snippet) VALUES (?, ?, ?, ?)",
            (now, role, content, yaml_snippet),
        )
        return int(cur.lastrowid)


def list_chat_messages(limit: int = 60) -> list[dict]:
    """Return recent chat messages in chronological order."""
    with _connect() as conn:
        rows = conn.execute(
            "SELECT id, created_at, role, content, yaml_snippet FROM ("
            "  SELECT id, created_at, role, content, yaml_snippet FROM chat_messages ORDER BY id DESC LIMIT ?"
            ") ORDER BY id ASC",
            (max(1, min(limit, 200)),),
        ).fetchall()
    return [dict(r) for r in rows]


def clear_chat_messages() -> None:
    """Clear all saved AI chat messages."""
    with _connect() as conn:
        conn.execute("DELETE FROM chat_messages")
