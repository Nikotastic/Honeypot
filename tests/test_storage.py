from honeypot.db.storage import Storage


def test_session_is_saved_with_logins_and_commands():
    storage = Storage(":memory:")
    session_id = storage.start_session("1.2.3.4")
    storage.record_login(session_id, "root", "123456", success=False, honeytoken=False)
    storage.record_command(session_id, "whoami")
    storage.end_session(session_id)

    ip, ended_at = storage.conn.execute(
        "SELECT ip, ended_at FROM sessions WHERE id = ?", (session_id,)
    ).fetchone()
    assert ip == "1.2.3.4"
    assert ended_at is not None

    logins = storage.conn.execute("SELECT COUNT(*) FROM login_attempts").fetchone()[0]
    assert logins == 1


def test_sql_injection_is_stored_as_plain_text():
    storage = Storage(":memory:")
    session_id = storage.start_session("1.2.3.4")
    malicious = "'; DROP TABLE commands; --"

    storage.record_command(session_id, malicious)

    saved = storage.conn.execute("SELECT command FROM commands").fetchone()[0]
    assert saved == malicious
