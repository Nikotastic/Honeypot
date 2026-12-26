"""Se encarga de manejar la conexion SSH: logueo, shell interactiva y comandos directos."""

import asyncio
import logging
from functools import partial

import asyncssh

from pathlib import Path
from honeypot.config import Settings
from honeypot.db.storage import Storage
from honeypot.llm.client import LLMClient, build_llm
from honeypot.shell.filesystem import HONEYTOKEN_PASSWORD
from honeypot.shell.shell import Shell

SERVER_VERSION = "OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
FAILED_ATTEMPTS_BEFORE_LOGIN = 1

WELCOME = (
    "Welcome to Ubuntu 22.04.2 LTS (GNU/Linux 5.15.0-105-generic x86_64)\r\n"
    "\r\n"
    " * Documentation:  https://help.ubuntu.com\r\n"
    "\r\n"
)

log = logging.getLogger("honeypot")


# Maneja la sesion: lo que el atacante escribe despues de loguearse
async def handle_client(
    process: asyncssh.SSHServerProcess, storage: Storage, llm: LLMClient | None, max_llm_calls: int
) -> None:
    """Maneja a sesion: lo que el atacante escribe despues de loguearse"""
    ip = process.get_extra_info("peername")[0]
    session_id = process.get_extra_info("session_id")
    shell = Shell(llm=llm, max_llm_calls=max_llm_calls, storage=storage, session_id=session_id)

    # caso 1: el atacante se loguea y escribe un comando (ssh root@honeypot "uname -a")
    if process.command:
        log.info("Comando directo | ip=%s | comando=%s", ip, process.command)
        storage.record_command(session_id, process.command)
        process.stdout.write(await shell.respond(process.command))
        process.exit(0)
        return

    # caso 2: el atacante se loguea y entra a la shell interactiva (ssh root@honeypot)
    process.stdout.write(WELCOME)

    while True:
        process.stdout.write(shell.prompt())

        try:
            # Espera a que el atacante escriba un comando y presione enter
            line = await process.stdin.readline()

        # El atacante cambió el tamaño de la ventana de su terminal
        except asyncssh.TerminalSizeChanged:
            continue

        except (asyncssh.BreakReceived, asyncssh.SignalReceived):
            process.stdout.write("^C\r\n")
            continue

        if not line:
            break

        command = line.strip()
        if not command:
            continue

        log.info("Comando | ip=%s | comando=%s", ip, command)
        storage.record_command(session_id, command)

        if command in ("exit", "logout"):
            break

        process.stdout.write(await shell.respond(command))

    process.exit(0)


class HoneypotSSHServer(asyncssh.SSHServer):
    """Maneja una conexión: se crea una instancia nueva por cada atacante."""

    def __init__(self, storage: Storage) -> None:
        self.storage = storage
        self.ip = "desconocida"
        self.session_id = ""
        self.failed_attempts = 0

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self.ip, _port = conn.get_extra_info("peername")
        self.session_id = self.storage.start_session(self.ip)
        conn.set_extra_info(session_id=self.session_id)
        log.info("Conexion entrante desde %s", self.ip)

    def connection_lost(self, exc: Exception | None) -> None:
        self.storage.end_session(self.session_id)
        if exc:
            log.warning("Conexion perdida desde %s | error=%r", self.ip, exc)
        else:
            log.info("Conexion perdida desde %s", self.ip)

    def begin_auth(self, username: str) -> bool:
        return True

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        log.info(
            "Intento de login | ip=%s | usuario=%s | contraseña=%s", self.ip, username, password
        )

        honeytoken = password == HONEYTOKEN_PASSWORD
        if honeytoken:
            log.warning("🚨 HONEYTOKEN USADO | ip=%s | usuario=%s", self.ip, username)

        success = honeytoken or self.failed_attempts >= FAILED_ATTEMPTS_BEFORE_LOGIN
        if not success:
            self.failed_attempts += 1

        self.storage.record_login(self.session_id, username, password, success, honeytoken)

        if success:
            log.info("Login exitoso | ip=%s | usuario=%s", self.ip, username)
        return success
    
def load_host_key(path: str) -> asyncssh.SSHKey:
    """Carga la llave del servidor. Si no existe, la genera y la guarda."""
    key_path = Path(path)
    if not key_path.exists():
        key_path.parent.mkdir(parents=True, exist_ok=True)
        key = asyncssh.generate_private_key("ssh-ed25519")
        key.write_private_key(key_path)
        log.warning("Llave de host nueva generada en %s", key_path)
    return asyncssh.read_private_key(key_path)

# Inicia el servidor SSH
async def start_server() -> None:
    settings = Settings()
    storage = Storage(settings.db_path)
    llm = build_llm(settings)
    log.info("IA: %s", settings.gemini_model if llm else "desactivada")
    try:
        await asyncssh.create_server(
            partial(HoneypotSSHServer, storage=storage),
            settings.host,
            settings.port,
            server_host_keys=[load_host_key(settings.host_key)],
            server_version=SERVER_VERSION,
            process_factory=partial(
                handle_client,
                storage=storage,
                llm=llm,
                max_llm_calls=settings.llm_max_calls_per_session,
            ),
        )
        log.info("Honeypot escuchando en %s:%s", settings.host, settings.port)
        await (
            asyncio.Event().wait()
        )  # Mantiene el servidor corriendo hasta que se interrumpa con Ctrl+C
    finally:
        storage.close()


def main() -> None:
    logging.basicConfig(
        level=logging.WARNING,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )
    log.setLevel(logging.INFO)
    try:
        asyncio.run(start_server())
    except KeyboardInterrupt:
        log.info("Honeypot detenido")
