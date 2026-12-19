import pytest


@pytest.fixture(autouse=True)
def _isolated_environment(monkeypatch, tmp_path):
    """Every test starts clean: no AI cache, no agent loop unless a test asks for it,
    and a throwaway history database (the real ~/.aegisai is never touched)."""
    monkeypatch.setenv("AEGISAI_CACHE", "0")
    monkeypatch.setenv("AEGISAI_AGENT", "0")
    monkeypatch.setenv("AEGISAI_DB", str(tmp_path / "history.db"))
    monkeypatch.delenv("AEGISAI_PROVIDER", raising=False)
    monkeypatch.delenv("AEGISAI_MODEL", raising=False)
