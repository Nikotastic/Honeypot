"""Dashboard web de solo lectura con estadísticas del honeypot"""

import sqlite3
from collections.abc import Iterator
from typing import Annotated

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Query

from honeypot.config import Settings
from honeypot.db import queries
from pathlib import Path
from fastapi import Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

settings = Settings()
app = FastAPI(title="Honeypot Dashboard", version="1.0")

STATIC_DIR = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self'; object-src 'none'; frame-ancestors 'none'"
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    """Agrega cabeceras de seguridad a todas las respuestas."""
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    # /docs usa scripts de un CDN, así que la CSP estricta no le aplica
    if not request.url.path.startswith(("/docs", "/openapi.json")):
        response.headers["Content-Security-Policy"] = CSP
    return response


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/sessions/{session_id}", include_in_schema=False)
def session_page(session_id: str) -> FileResponse:
    return FileResponse(STATIC_DIR / "session.html")

def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


def get_db() -> Iterator[sqlite3.Connection]:
    """Abre una conexión por petición y la cierra al terminar."""
    conn = queries.connect_readonly(settings.db_path)
    try:
        yield conn
    finally:
        conn.close()


Db = Annotated[sqlite3.Connection, Depends(get_db)]
Limit = Annotated[int, Query(ge=1, le=100)]


@app.get("/api/summary")
def summary(db: Db):
    """Devuelve un resumen de la actividad del honeypot"""
    return queries.summary(db)


@app.get("/api/top-passwords")
def top_passwords(db: Db, limit: Limit = 10) -> list[dict]:
    """Devuelve las contraseñas más usadas en los intentos de login"""
    return queries.top_passwords(db, limit)


@app.get("/api/top-commands")
def top_commands(db: Db, limit: Limit = 10) -> list[dict]:
    """Devuelve los comandos más usados en las sesiones"""
    return queries.top_commands(db, limit)


@app.get("/api/llm-stats")
def llm_stats(db: Db) -> list[dict]:
    """Devuelve estadísticas de las llamadas al LLM"""
    return queries.llm_stats(db)


@app.get("/api/sessions")
def sessions(db: Db, limit: Limit = 50) -> list[dict]:
    """Devuelve las sesiones más recientes"""
    return queries.recent_sessions(db, limit)


@app.get("/api/sessions/{session_id}")
def session(session_id: str, db: Db) -> dict:
    """Devuelve el detalle de una sesión"""
    detail = queries.session_detail(db, session_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="Sesión no encontrada")
    return detail


def main() -> None:
    """Arranca el servidor del dashboard"""
    uvicorn.run(app, host=settings.dashboard_host, port=settings.dashboard_port)
