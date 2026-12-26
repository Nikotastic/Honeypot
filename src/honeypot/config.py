"""Configuracion del honeypot, leida desde el archivo .env"""

from typing import Literal

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="HONEYPOT_",
        env_file=".env",
        extra="ignore",
    )

    # Servidor
    host: str = "127.0.0.1"
    port: int = 2222
    host_key: str = "data/ssh_host_key"
    db_path: str = "data/honeypot.db"

    # LLM
    llm_provider: Literal["gemini", "none"] = "none"
    gemini_api_key: SecretStr | None = None
    gemini_model: str | None = None
    llm_max_calls_per_session: int = 20
    llm_timeout_seconds: float = 4.0

    # Dashboard
    dashboard_host: str = "127.0.0.1"
    dashboard_port: int = 8080
