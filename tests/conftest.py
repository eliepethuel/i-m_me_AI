"""Fixtures communes : base SQLite temporaire et faux client Anthropic (aucun appel réseau)."""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


@pytest.fixture(autouse=True)
def temp_env(tmp_path, monkeypatch):
    from backend import auth, config, db
    monkeypatch.setenv("IMME_DB_PATH", str(tmp_path / "test.db"))
    monkeypatch.setenv("IMME_ADMIN_USERNAME", "admin")
    monkeypatch.setenv("IMME_ADMIN_PASSWORD_HASH", auth.hash_secret("correct-password"))
    monkeypatch.setenv("IMME_MASTER_KEY_HASH", auth.hash_secret("correct-master-key"))
    monkeypatch.setenv("IMME_ENABLE_FALLBACKS", "false")
    # Les tests ne doivent jamais dépendre du .env réel du développeur.
    monkeypatch.setenv("IMME_PROVIDER", "anthropic")
    monkeypatch.setenv("IMME_MODEL", "claude-opus-5-5")
    monkeypatch.setenv("IMME_OPENAI_BASE_URL", "")
    monkeypatch.setenv("IMME_OPENAI_API_KEY", "")
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    config.get_settings.cache_clear()
    db.init_db()
    auth.throttle._failures.clear()
    yield
    config.get_settings.cache_clear()


def text_block(text):
    return SimpleNamespace(type="text", text=text)


def tool_block(name, args, block_id="toolu_1"):
    return SimpleNamespace(type="tool_use", id=block_id, name=name, input=args)


def message(blocks, stop_reason="end_turn"):
    return SimpleNamespace(content=blocks, stop_reason=stop_reason)


class _FakeStream:
    def __init__(self, msg):
        self._msg = msg

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def __aiter__(self):
        for block in self._msg.content:
            if block.type == "text":
                yield SimpleNamespace(type="text", text=block.text)

    async def get_final_message(self):
        return self._msg


class FakeClient:
    """Rejoue une liste de réponses scriptées et mémorise les requêtes reçues."""

    def __init__(self, scripted):
        self._scripted = list(scripted)
        self.requests = []
        self.messages = self
        self.beta = SimpleNamespace(messages=self)

    def stream(self, **kwargs):
        self.requests.append(copy.deepcopy(kwargs))
        return _FakeStream(self._scripted.pop(0))
