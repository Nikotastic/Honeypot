"""Shell falsa de una sesión.

 Cada atacante tiene su propia shell, con su propio directorio de trabajo.
"""

import logging
import time

from honeypot.shell.ports import ResponseStore
from honeypot.llm.client import LLMClient, LLMError
from honeypot.llm.prompts import SYSTEM_PROMPT, build_prompt
from honeypot.shell.filesystem import HOME, Directory, FakeFilesystem, File

log = logging.getLogger("honeypot")

HOSTNAME = "srv-prod-01"
MAX_OUTPUT_LINES = 40

# Comando que responde segun el tecto completo del comando
EXACT = {
    "uname -a": (
        f"Linux {HOSTNAME} 5.15.0-105-generic #115-Ubuntu SMP "
        "Mon Apr 15 09:52:04 UTC 2024 x86_64 x86_64 x86_64 GNU/Linux"
    ),
    "uname -m": "x86_64",
}

# Comando que se respionde segun el nombre, sin importar los argumentos
BY_NAME = {
    "whoami": "root",
    "id": "uid=0(root) gid=0(root) groups=0(root)",
    "hostname": HOSTNAME,
    "uname": "Linux",
    "nproc": "4",
    "uptime": " 14:32:01 up 47 days,  3:12,  1 user,  load average: 0.08, 0.03, 0.01",
}

# Comando que en un linux real no imprime nada
SILENT = {"export", "unset", "clear", "history"}


def clean_output(text: str) -> str:
    """Limpia la respuesta del LLM para que parezca salida de terminal."""
    lines = [line for line in text.strip("\n").splitlines() if not line.startswith("```")]
    return "\n".join(lines[:MAX_OUTPUT_LINES]).rstrip()


class Shell:
    """Una shell por sesion: cada atacante tiene su propia shell, con su propio directorio de trabajo y variables de entorno."""

    def __init__(
        self,
        llm: LLMClient | None = None,
        max_llm_calls: int = 20,
        storage: ResponseStore | None = None,
        session_id: str = "",
    ) -> None:

        self.fs = FakeFilesystem()
        self.cwd = HOME
        self.llm = llm
        self.max_llm_calls = max_llm_calls
        self.llm_calls = 0
        self.storage = storage
        self.session_id = session_id

    def prompt(self) -> str:
        if self.cwd == HOME:
            location = "~"
        elif self.cwd.startswith(HOME + "/"):
            location = "~" + self.cwd[len(HOME) :]
        else:
            location = self.cwd
        return f"root@{HOSTNAME}:{location}# "

    async def respond(self, line: str) -> str:
        """Responde una línea completa, que puede traer varios comandos separados por ';'."""
        outputs = []
        for command in line.split(";"):
            command = command.strip()
            if command:
                output = await self.run_one(command)
                if output:
                    outputs.append(output)

        if not outputs:
            return ""
        return "\n".join(outputs).replace("\n", "\r\n") + "\r\n"

    async def run_one(self, command: str) -> str:
        if command in EXACT:
            return EXACT[command]

        name, _, args = command.partition(" ")
        args = args.strip()

        # Con tuberías o redirecciones, nuestras respuestas fijas no sirven
        if "|" in command or ">" in command:
            return await self.ask_llm(command, name)

        handlers = {"cd": self.cd, "pwd": self.pwd, "ls": self.ls, "cat": self.cat}
        if name in handlers:
            return handlers[name](args)
        if name == "echo":
            return args.strip("\"'")
        if name in BY_NAME:
            return BY_NAME[name]
        if name in SILENT:
            return ""
        return await self.ask_llm(command, name)

    async def ask_llm(self, command: str, name: str) -> str:
        """Último recurso: caché primero, LLM después, 'command not found' si todo falla."""
        not_found = f"-bash: {name}: command not found"

        if self.llm is None:
            return not_found

        if self.storage:
            cached = self.storage.get_cached(self.cwd, command)
            if cached is not None:
                self.record(command, "cache", 0)
                return cached

        if self.llm_calls >= self.max_llm_calls:
            log.info("Límite de LLM alcanzado | comando=%s", command)
            self.record(command, "limit", None)
            return not_found

        self.llm_calls += 1
        start = time.perf_counter()
        try:
            output = await self.llm.complete(SYSTEM_PROMPT, build_prompt(command, self.cwd))
        except LLMError as exc:
            log.warning("LLM falló | comando=%s | error=%s", command, exc)
            self.record(command, "error", self.elapsed_ms(start))
            return not_found

        output = clean_output(output)
        if self.storage:
            self.storage.save_cache(self.cwd, command, output)
        self.record(command, "llm", self.elapsed_ms(start))
        return output

    def record(self, command: str, source: str, latency_ms: int | None) -> None:
        if self.storage:
            self.storage.record_llm_call(self.session_id, command, source, latency_ms)

    @staticmethod
    def elapsed_ms(start: float) -> int:
        return round((time.perf_counter() - start) * 1000)

    def pwd(self, args: str) -> str:
        return self.cwd

    def cd(self, args: str) -> str:
        path = self.fs.resolve(self.cwd, args)
        node = self.fs.get(path)
        if node is None:
            return f"-bash: cd: {args}: No such file or directory"
        if isinstance(node, File):
            return f"-bash: cd: {args}: Not a directory"
        self.cwd = path
        return ""

    def ls(self, args: str) -> str:
        parts = args.split()
        flags = "".join(p[1:] for p in parts if p.startswith("-"))
        paths = [p for p in parts if not p.startswith("-")]
        target = paths[0] if paths else "."

        node = self.fs.get(self.fs.resolve(self.cwd, target))
        if node is None:
            return f"ls: cannot access '{target}': No such file or directory"
        if isinstance(node, File):
            return target

        names = sorted(node.children)
        if "a" not in flags:
            names = [n for n in names if not n.startswith(".")]
        return "  ".join(names)

    def cat(self, args: str) -> str:
        if not args:
            return ""
        node = self.fs.get(self.fs.resolve(self.cwd, args))
        if node is None:
            return f"cat: {args}: No such file or directory"
        if isinstance(node, Directory):
            return f"cat: {args}: Is a directory"
        return node.content.rstrip("\n")
