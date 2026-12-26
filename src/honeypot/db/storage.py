"""Base de datos para el honeypot."""

import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    ip TEXT NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT
);

CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(id),
    username TEXT NOT NULL,
    password TEXT NOT NULL,
    success INTEGER NOT NULL,
    honeytoken INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS commands (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(id),
    command TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS llm_cache (
    cwd TEXT NOT NULL,
    command TEXT NOT NULL,
    output TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (cwd, command)
);

CREATE TABLE IF NOT EXISTS llm_calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    command TEXT NOT NULL,
    source TEXT NOT NULL,
    latency_ms INTEGER,
    created_at TEXT NOT NULL
);
"""


def now() -> str:
    return datetime.now(UTC).isoformat()


class Storage:
    def __init__(self, path: str = "honeypot.db") -> None:
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(path)
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def start_session(self, ip: str) -> str:
        session_id = str(uuid.uuid4())
        with self.conn:
            self.conn.execute(
                "INSERT INTO sessions (id, ip, started_at) VALUES (?, ?, ?)",
                (session_id, ip, now()),
            )
        return session_id

    def end_session(self, session_id: str) -> None:
        with self.conn:
            self.conn.execute(
                "UPDATE sessions SET ended_at = ? WHERE id = ?",
                (now(), session_id),
            )

    def record_login(
        self, session_id: str, username: str, password: str, success: bool, honeytoken: bool
    ) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO login_attempts "
                "(session_id, username, password, success, honeytoken, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (session_id, username, password, success, honeytoken, now()),
            )

    def record_command(self, session_id: str, command: str) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO commands (session_id, command, created_at) VALUES (?, ?, ?)",
                (session_id, command, now()),
            )

    def get_cached(self, cwd: str, command: str) -> str | None:
        row = self.conn.execute(
            "SELECT output FROM llm_cache WHERE cwd = ? AND command = ?",
            (cwd, command),
        ).fetchone()
        return row[0] if row else None

    def save_cache(self, cwd: str, command: str, output: str) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO llm_cache (cwd, command, output, created_at) "
                "VALUES (?, ?, ?, ?)",
                (cwd, command, output, now()),
            )

    def record_llm_call(
        self, session_id: str, command: str, source: str, latency_ms: int | None
    ) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO llm_calls (session_id, command, source, latency_ms, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (session_id, command, source, latency_ms, now()),
            )

    def close(self) -> None:
        self.conn.close()
