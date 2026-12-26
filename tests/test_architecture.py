from pathlib import Path

import honeypot

SRC = Path(honeypot.__file__).parent


def imports_in(package: str) -> str:
    files = (SRC / package).glob("*.py")
    return "\n".join(file.read_text(encoding="utf-8") for file in files)


def test_shell_does_not_depend_on_db_or_ssh():
    code = imports_in("shell")
    assert "honeypot.db" not in code
    assert "honeypot.ssh" not in code


def test_dashboard_does_not_depend_on_ssh_or_shell():
    code = imports_in("dashboard")
    assert "honeypot.ssh" not in code
    assert "honeypot.shell" not in code
