"""Puertos de la shell"""

from typing import Protocol


class ResponseStore(Protocol):
    """Guarda respuestas en cache y registra de donde salio cada una"""

    def get_cached(self, cwd: str, command: str) -> str | None: ...

    def save_cache(self, cwd: str, command: str, output: str) -> None: ...

    def record_llm_call(
        self, session_id: str, command: str, source: str, latency_ms: int | None
    ) -> None: ...
