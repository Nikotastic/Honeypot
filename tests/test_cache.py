import asyncio

from honeypot.db.storage import Storage
from honeypot.llm.client import FakeLLMClient
from honeypot.shell.shell import Shell


def run(shell: Shell, line: str) -> str:
    return asyncio.run(shell.respond(line))


def sources(storage: Storage) -> list[str]:
    rows = storage.conn.execute("SELECT source FROM llm_calls ORDER BY id").fetchall()
    return [row[0] for row in rows]


def test_repeated_command_uses_cache():
    storage = Storage(":memory:")
    llm = FakeLLMClient(reply="15Gi")
    shell = Shell(llm=llm, storage=storage)

    first = run(shell, "free -h")
    second = run(shell, "free -h")

    assert first == second
    assert len(llm.calls) == 1
    assert sources(storage) == ["llm", "cache"]


def test_cache_is_shared_between_sessions():
    storage = Storage(":memory:")
    llm = FakeLLMClient(reply="15Gi")

    run(Shell(llm=llm, storage=storage), "free -h")
    run(Shell(llm=llm, storage=storage), "free -h")

    assert len(llm.calls) == 1


def test_failures_are_not_cached():
    storage = Storage(":memory:")
    shell = Shell(llm=FakeLLMClient(fail=True), storage=storage)

    run(shell, "free -h")

    assert storage.get_cached("/root", "free -h") is None
    assert sources(storage) == ["error"]


def test_cache_depends_on_current_directory():
    storage = Storage(":memory:")
    llm = FakeLLMClient(reply="ok")
    shell = Shell(llm=llm, storage=storage)

    run(shell, "stat config.yml")
    run(shell, "cd /etc")
    run(shell, "stat config.yml")

    assert len(llm.calls) == 2


def test_cached_answers_work_after_llm_limit():
    storage = Storage(":memory:")
    llm = FakeLLMClient(reply="15Gi")
    shell = Shell(llm=llm, storage=storage, max_llm_calls=1)

    run(shell, "free -h")
    run(shell, "ps aux")
    repeated = run(shell, "free -h")

    assert repeated == "15Gi\r\n"
    assert sources(storage) == ["llm", "limit", "cache"]
