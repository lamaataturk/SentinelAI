"""Unified dashboard: one API per mode, and the .env file feeds GROQ_API_KEY without overriding the shell."""
from __future__ import annotations

from sentinelai.platform.config import dashboard_api_urls, load_env_file


def test_each_mode_has_its_own_api_address():
    assert dashboard_api_urls({}) == {"demo": "http://127.0.0.1:8000", "live": "http://127.0.0.1:8001",
                                      "lab": "http://127.0.0.1:8002"}
    single_live = dashboard_api_urls({"SENTINELAI_MODE": "live", "SENTINELAI_API_URL": "http://127.0.0.1:9000/"})
    assert single_live == {"demo": "http://127.0.0.1:8000", "live": "http://127.0.0.1:9000",
                           "lab": "http://127.0.0.1:8002"}
    explicit = dashboard_api_urls({"SENTINELAI_DEMO_API_URL": "http://a:1", "SENTINELAI_LIVE_API_URL": "http://b:2",
                                   "SENTINELAI_API_URL": "http://c:3"})
    assert explicit == {"demo": "http://a:1", "live": "http://b:2", "lab": "http://127.0.0.1:8002"}


def test_env_file_is_read_but_never_overrides_the_shell(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("# comment\nSENTINELAI_TEST_KEY=from-file\nexport SENTINELAI_TEST_OTHER='quoted'\n")
    monkeypatch.delenv("SENTINELAI_TEST_KEY", raising=False)
    monkeypatch.setenv("SENTINELAI_TEST_OTHER", "from-shell")
    assert load_env_file(env)
    import os
    assert os.environ["SENTINELAI_TEST_KEY"] == "from-file" and os.environ["SENTINELAI_TEST_OTHER"] == "from-shell"
    monkeypatch.delenv("SENTINELAI_TEST_KEY", raising=False)
    assert not load_env_file(tmp_path / "missing.env")
