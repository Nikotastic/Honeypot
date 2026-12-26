"""Consulta de solo lectura para el dashboard"""

import sqlite3
from pathlib import Path


def connect_readonly(path: str) -> sqlite3.Connection:
    """Abre la base de datos en modo solo lectura: el dashboard nunca puede modificarla."""
    uri = Path(path).resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def summary(conn: sqlite3.Connection) -> dict:
    """Devuelve un resumen de la actividad del honeypot"""
    row = conn.execute(
        """
        SELECT
            (SELECT COUNT(*) FROM sessions) AS sessions,
            (SELECT COUNT(DISTINCT ip) FROM sessions) AS unique_ips,
            (SELECT COUNT(*) FROM login_attempts) AS login_attempts,
            (SELECT COUNT(*) FROM login_attempts WHERE success = 1) AS successful_logins,
            (SELECT COUNT(*) FROM login_attempts WHERE honeytoken = 1) AS honeytoken_uses,
            (SELECT COUNT(*) FROM commands) AS commands
        """
    ).fetchone()
    return dict(row)


def top_passwords(conn: sqlite3.Connection, limit: int = 10) -> list[dict]:
    """Devuelve las contraseñas más usadas en los intentos de login"""
    rows = conn.execute(
        """
        SELECT password, COUNT(*) AS attempts
        FROM login_attempts
        GROUP BY password
        ORDER BY attempts DESC, password
        LIMIT ?
        """,
        (limit,),
    )
    return [dict(row) for row in rows]


def top_commands(conn: sqlite3.Connection, limit: int = 10) -> list[dict]:
    """Devuelve los comandos más usados en las sesiones"""
    rows = conn.execute(
        """
        SELECT command, COUNT(*) AS uses
        FROM commands
        GROUP BY command
        ORDER BY uses DESC, command
        LIMIT ?
        """,
        (limit,),
    )
    return [dict(row) for row in rows]


def llm_stats(conn: sqlite3.Connection) -> list[dict]:
    """Devuelve estadísticas de las llamadas al LLM"""
    rows = conn.execute(
        """
        SELECT source, COUNT(*) AS calls, ROUND(AVG(latency_ms)) AS avg_latency_ms
        FROM llm_calls
        GROUP BY source
        ORDER BY calls DESC
        """
    )
    return [dict(row) for row in rows]


def recent_sessions(conn: sqlite3.Connection, limit: int = 50) -> list[dict]:
    """Devuelve las sesiones más recientes, con el número de intentos de login y comandos ejecutados"""
    rows = conn.execute(
        """
        SELECT
            s.id, s.ip, s.started_at, s.ended_at,
            (SELECT COUNT(*) FROM login_attempts l WHERE l.session_id = s.id) AS login_attempts,
            (SELECT COUNT(*) FROM commands c WHERE c.session_id = s.id) AS commands
        FROM sessions s
        ORDER BY s.started_at DESC
        LIMIT ?
        """,
        (limit,),
    )
    return [dict(row) for row in rows]


def session_detail(conn: sqlite3.Connection, session_id: str) -> dict | None:
    """Devuelve los detalles de una sesión, incluyendo intentos de login y comandos ejecutados"""
    session = conn.execute("SELECT * FROM sessions WHERE id = ?", (session_id,)).fetchone()
    if session is None:
        return None

    logins = conn.execute(
        "SELECT username, password, success, honeytoken, created_at "
        "FROM login_attempts WHERE session_id = ? ORDER BY id",
        (session_id,),
    )
    commands = conn.execute(
        "SELECT command, created_at FROM commands WHERE session_id = ? ORDER BY id",
        (session_id,),
    )
    return {
        **dict(session),
        "logins": [dict(row) for row in logins],
        "commands": [dict(row) for row in commands],
    }
