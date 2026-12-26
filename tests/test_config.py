from honeypot.config import Settings


def test_settings_read_enviroment_variables(monkeypatch):
    monkeypatch.setenv("HONEYPOT_PORT", "2200")
    monkeypatch.setenv("HONEYPOT_GEMINI_API_KEY", "secret-key")

    settings = Settings(_env_file=None)  # No leer el archivo .env para este test

    assert settings.port == 2200
    assert settings.gemini_api_key.get_secret_value() == "secret-key"


def test_api_key_is_hidden_when_prited(monkeypatch):
    monkeypatch.setenv("HONEYPOT_GEMINI_API_KEY", "secret-key")

    settings = Settings(_env_file=None)

    assert "secret-key" not in str(settings)
