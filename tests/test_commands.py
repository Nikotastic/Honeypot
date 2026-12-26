import asyncio

import pytest

from honeypot.llm.client import FakeLLMClient
from honeypot.llm.prompts import SYSTEM_PROMPT
from honeypot.shell.shell import HOSTNAME, Shell, clean_output


def run(shell: Shell, line: str) -> str:
    """Ejecuta un comando en la shell y devuelve la salida completa."""
    return asyncio.run(shell.respond(line))


@pytest.fixture
def shell() -> Shell:
    return Shell()


def test_whoami_returns_root(shell):
    assert run(shell, "whoami") == "root\r\n"


def test_unknown_command_returns_not_found(shell):
    assert run(shell, "nmap") == "-bash: nmap: command not found\r\n"


def test_multiple_commands_separated_by_semicolon(shell):
    assert run(shell, "whoami; pwd") == "root\r\n/root\r\n"


def test_cd_changes_directory(shell):
    run(shell, "cd /tmp")
    assert run(shell, "pwd") == "/tmp\r\n"
    assert shell.prompt() == "root@srv-prod-01:/tmp# "


def test_cd_to_missing_directory_fails(shell):
    assert "No such file or directory" in run(shell, "cd /nope")
    assert shell.cwd == "/root"


def test_cat_reads_file(shell):
    assert "db_user=admin" in run(shell, "cat notes.txt")


def test_ls_hides_dotfiles_unless_a_flag(shell):
    assert ".bashrc" not in run(shell, "ls")
    assert ".bashrc" in run(shell, "ls -a")


def test_sessions_do_not_share_state():
    first, second = Shell(), Shell()
    run(first, "cd /tmp")
    assert run(second, "pwd") == "/root\r\n"


# --- LLM ---


def test_known_command_does_not_call_llm():
    llm = FakeLLMClient(reply="nope")
    shell = Shell(llm=llm)

    run(shell, "ls")

    assert llm.calls == []


def test_unknown_command_uses_llm():
    llm = FakeLLMClient(reply="Filesystem  Size")
    shell = Shell(llm=llm)

    assert run(shell, "df -h") == "Filesystem  Size\r\n"
    assert len(llm.calls) == 1


def test_llm_receives_command_and_current_directory():
    llm = FakeLLMClient(reply="ok")
    shell = Shell(llm=llm)
    run(shell, "cd /tmp")

    run(shell, "free -h")

    system, prompt = llm.calls[0]
    assert system == SYSTEM_PROMPT
    assert "/tmp" in prompt
    assert "free -h" in prompt


def test_llm_failure_falls_back_to_not_found():
    shell = Shell(llm=FakeLLMClient(fail=True))

    assert run(shell, "df -h") == "-bash: df: command not found\r\n"


def test_llm_call_limit_per_session():
    llm = FakeLLMClient(reply="ok")
    shell = Shell(llm=llm, max_llm_calls=1)

    run(shell, "df -h")
    second = run(shell, "free -h")

    assert second == "-bash: free: command not found\r\n"
    assert len(llm.calls) == 1


def test_pipes_go_to_llm():
    llm = FakeLLMClient(reply="4")
    shell = Shell(llm=llm)

    run(shell, "cat /proc/cpuinfo | grep -c processor")

    assert len(llm.calls) == 1


def test_clean_output_removes_code_fences():
    assert clean_output("```bash\nhello\n```") == "hello"


def test_system_prompt_uses_same_hostname_as_shell():
    assert HOSTNAME in SYSTEM_PROMPT


def test_clean_output_keeps_leading_spaces():
    assert clean_output("   total  used\nMem:  15Gi") == "   total  used\nMem:  15Gi"
