import asyncio

import pytest

from honeypot.config import Settings
from honeypot.llm.client import FakeLLMClient, LLMError, build_llm


def test_fake_client_returns_reply_and_records_calls():
    llm = FakeLLMClient(reply="Linux")

    result = asyncio.run(llm.complete("system", "uname"))

    assert result == "Linux"
    assert llm.calls == [("system", "uname")]


def test_fake_client_can_simulate_failure():
    llm = FakeLLMClient(fail=True)

    with pytest.raises(LLMError):
        asyncio.run(llm.complete("system", "uname"))


def test_build_llm_returns_none_when_disabled():
    settings = Settings(_env_file=None, llm_provider="none")

    assert build_llm(settings) is None


def test_build_llm_fails_clearly_without_api_key():
    settings = Settings(_env_file=None, llm_provider="gemini")

    with pytest.raises(ValueError, match="API_KEY"):
        build_llm(settings)
