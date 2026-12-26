"""Prueba manual: le pide al LLM la salida de un comando y la compara con la salida real del comando."""

import asyncio
import sys
import time

from honeypot.config import Settings
from honeypot.llm import build_llm

SYSTEM = (
    "You are the terminal of an Ubuntu 22.04 server. "
    "Reply only with the raw output of the command. No explanations, no markdown."
)


async def main(command: str) -> None:
    llm = build_llm(Settings())
    if llm is None:
        print("La IA está apagada: pon HONEYPOT_LLM_PROVIDER=gemini en el .env")
        return

    for attempt in (1, 2):
        start = time.perf_counter()
        output = await llm.complete(SYSTEM, command)
        elapsed = time.perf_counter() - start
        print(f"--- llamada {attempt}: {elapsed:.2f} s ---")

    print(output)


asyncio.run(main(" ".join(sys.argv[1:]) or "cat /proc/cpuinfo"))
