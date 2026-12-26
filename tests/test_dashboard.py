import sqlite3

import pytest
from fastapi.testclient import TestClient

from honeypot.dashboard.app import app, get_db
from honeypot.db import queries
from honeypot.db.storage import Storage


@pytest.fixture
def db_path(tmp_path) -> str:
    path = str(tmp_path / "test.db")
    storage = Storage(path)
    session_id = storage.start_session("1.2.3.4")
    storage.record_login(session_id, "root", "123456", success=False, honeytoken=False)
    storage.record_login(session_id, "root", "123456", success=True, honeytoken=False)
    storage.record_command(session_id, "whoami")
    storage.end_session(session_id)
    storage.close()
    return path


@pytest.fixture
def client(db_path):
    def override_db():
        conn = queries.connect_readonly(db_path)
        try:
            yield conn
        finally:
            conn.close()

    app.dependency_overrides[get_db] = override_db
    yield TestClient(app)
    app.dependency_overrides.clear()


def test_summary_counts(client):
    data = client.get("/api/summary").json()

    assert data["sessions"] == 1
    assert data["login_attempts"] == 2
    assert data["successful_logins"] == 1
    assert data["commands"] == 1


def test_top_passwords(client):
    assert client.get("/api/top-passwords").json() == [{"password": "123456", "attempts": 2}]


def test_session_detail(client):
    session_id = client.get("/api/sessions").json()[0]["id"]

    detail = client.get(f"/api/sessions/{session_id}").json()

    assert detail["ip"] == "1.2.3.4"
    assert [c["command"] for c in detail["commands"]] == ["whoami"]


def test_unknown_session_returns_404(client):
    assert client.get("/api/sessions/does-not-exist").status_code == 404


def test_limit_is_validated(client):
    assert client.get("/api/top-passwords?limit=1000").status_code == 422


def test_readonly_connection_cannot_write(db_path):
    conn = queries.connect_readonly(db_path)

    with pytest.raises(sqlite3.OperationalError, match="readonly"):
        conn.execute("DELETE FROM sessions")


def test_index_serves_html(client):
    response = client.get("/")

    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]


def test_pages_send_strict_content_security_policy(client):
    csp = client.get("/").headers["content-security-policy"]

    assert "script-src 'self'" in csp
    assert "unsafe-inline" not in csp


def test_static_script_is_served(client):
    assert client.get("/static/app.js").status_code == 200


def test_index_serves_dashboard(client):
    response = client.get("/")

    assert response.status_code == 200
    assert "Contraseñas más probadas" in response.text
