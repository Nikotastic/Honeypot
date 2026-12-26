"""Cliente de LLM: Un contrato común y una implementación por proveedor"""

import asyncio
from typing import Protocol

from google import genai
from google.genai import types

from honeypot.config import Settings


class LLMError(Exception):
    """El LLM no pudo responder: error de red, cuota agotada, timeout..."""


class LLMClient(Protocol):
    """El contrato: cualquier cliente de LLM debe implementar este método"""

    async def complete(self, system: str, prompt: str) -> str: ...


class GeminiClient:
    """Cliente de LLM para el proveedor de Gemini"""

    def __init__(self, api_key: str, model: str, timeout: float) -> None:
        self._client = genai.Client(api_key=api_key)
        self._model = model
        self._timeout = timeout

    async def complete(self, system: str, prompt: str) -> str:
        config = types.GenerateContentConfig(
            system_instruction=system,
            temperature=0.2,
            max_output_tokens=800,
        )
        try:
            response = await asyncio.wait_for(
                self._client.aio.models.generate_content(
                    model=self._model, contents=prompt, config=config
                ),
                timeout=self._timeout,
            )
        except TimeoutError as exc:
            raise LLMError(f"timeout after {self._timeout}s") from exc
        except Exception as exc:
            raise LLMError(str(exc)) from exc
        return response.text or ""


class FakeLLMClient:
    """Cliente de LLM falso para pruebas: devuelve respuestas predefinidas"""

    def __init__(self, reply: str = "", fail: bool = False) -> None:
        self.reply = reply
        self.fail = fail
        self.calls: list[tuple[str, str]] = []  # Guarda los prompts para verificar en pruebas

    async def complete(self, system: str, prompt: str) -> str:
        self.calls.append((system, prompt))
        if self.fail:
            raise LLMError("Fake failure")
        return self.reply


def build_llm(settings: Settings) -> LLMClient | None:
    """Crea el cliente según la configuración. Devuelve None si la IA está apagada."""
    if settings.llm_provider == "gemini":
        if settings.gemini_api_key is None or not settings.gemini_model:
            raise ValueError("Falta HONEYPOT_GEMINI_API_KEY o HONEYPOT_GEMINI_MODEL en el .env")
        return GeminiClient(
            api_key=settings.gemini_api_key.get_secret_value(),
            model=settings.gemini_model,
            timeout=settings.llm_timeout_seconds,
        )
    return None
