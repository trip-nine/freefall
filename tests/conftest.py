import pytest

from freefall.server.auth import TOKEN_ENV

TEST_TOKEN = "t" * 40


@pytest.fixture(autouse=True)
def brain_token(monkeypatch):
    """Every Hub in the tests uses this token instead of ~/.freefall/brain.token."""
    monkeypatch.setenv(TOKEN_ENV, TEST_TOKEN)
    return TEST_TOKEN
