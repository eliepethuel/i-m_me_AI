"""Fournisseur au format OpenAI, testé contre un serveur simulé (aucun appel réseau)."""
import asyncio
import json

import httpx
import pytest

from backend import config, db
from backend.agent.loop import run_turn
from backend.agent.providers import OpenAICompatProvider, ProviderError, to_openai_messages

from .test_loop import make_registry, types


def sse(*chunks):
    body = "".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n"
    return httpx.Response(200, content=body.encode(), headers={"content-type": "text/event-stream"})


def delta(finish=None, **fields):
    return {"choices": [{"delta": fields, "finish_reason": finish}]}


@pytest.fixture
def settings(monkeypatch):
    monkeypatch.setenv("IMME_PROVIDER", "openai_compat")
    monkeypatch.setenv("IMME_OPENAI_BASE_URL", "http://fake.test/v1")
    monkeypatch.setenv("IMME_OPENAI_API_KEY", "test-key")
    monkeypatch.setenv("IMME_MODEL", "modele-test")
    config.get_settings.cache_clear()
    return config.get_settings()


def run(provider, calls, text="bonjour"):
    cid = db.create_conversation("t")

    async def collect():
        return [e async for e in run_turn(cid, text, "admin", registry=make_registry(calls), provider=provider)]

    return cid, asyncio.run(collect())


def test_tool_round_trip_through_openai_format(settings):
    requests = []
    replies = [
        sse(delta(content="je "), delta(content="regarde"),
            delta(tool_calls=[{"index": 0, "id": "call_1", "function": {"name": "echo", "arguments": '{"te'}}]),
            delta(tool_calls=[{"index": 0, "function": {"arguments": 'xt": "salut"}'}}]),
            delta(finish="tool_calls")),
        sse(delta(content="terminé"), delta(finish="stop")),
    ]

    def handler(request):
        requests.append(json.loads(request.content))
        assert request.headers["authorization"] == "Bearer test-key"
        assert str(request.url) == "http://fake.test/v1/chat/completions"
        return replies.pop(0)

    calls = []
    cid, events = run(OpenAICompatProvider(settings, httpx.MockTransport(handler)), calls)

    assert calls == [("echo", {"text": "salut"})]
    assert types(events) == ["text", "text", "tool_start", "tool_end", "text", "done"]
    first, second = requests
    assert first["model"] == "modele-test" and first["messages"][0]["role"] == "system"
    assert {t["function"]["name"] for t in first["tools"]} == {"echo", "probe"}
    # 2e requête : l'appel de tool puis son résultat, au format OpenAI
    assert second["messages"][-2]["tool_calls"][0]["function"] == {"name": "echo", "arguments": '{"text": "salut"}'}
    assert second["messages"][-1] == {"role": "tool", "tool_call_id": "call_1", "content": '{"echo": "salut"}'}
    # l'historique reste stocké au format pivot
    stored = db.load_messages(cid)
    assert stored[1]["content"][-1] == {"type": "tool_use", "id": "call_1", "name": "echo", "input": {"text": "salut"}}


def test_guardrail_applies_whatever_the_provider(settings):
    """Tool actif demandé par un modèle tiers : toujours bloqué sans cible déclarée."""
    replies = [
        sse(delta(tool_calls=[{"index": 0, "id": "", "function": {"name": "probe", "arguments": '{"host": "example.com"}'}}]),
            delta(finish="tool_calls")),
        sse(delta(content="déclare la cible"), delta(finish="stop")),
    ]
    calls = []
    _, events = run(OpenAICompatProvider(settings, httpx.MockTransport(lambda r: replies.pop(0))), calls)
    assert calls == []
    assert {"type": "auth_required", "target": "example.com"} in events
    assert next(e for e in events if e["type"] == "tool_end")["status"] == "blocked"


def test_malformed_tool_arguments_are_not_executed(settings):
    replies = [
        sse(delta(tool_calls=[{"index": 0, "id": "c", "function": {"name": "echo", "arguments": '{"text": "x'}}]),
            delta(finish="tool_calls")),
        sse(delta(content="ok"), delta(finish="stop")),
    ]
    calls = []
    _, events = run(OpenAICompatProvider(settings, httpx.MockTransport(lambda r: replies.pop(0))), calls)
    assert calls == [] and next(e for e in events if e["type"] == "tool_end")["status"] == "error"


@pytest.mark.parametrize("status,needle", [(401, "IMME_OPENAI_API_KEY"), (429, "Quota"), (404, "IMME_MODEL")])
def test_http_errors_are_readable(settings, status, needle):
    transport = httpx.MockTransport(lambda r: httpx.Response(status, json={"error": {"message": "détail"}}))
    _, events = run(OpenAICompatProvider(settings, transport), [])
    assert types(events) == ["error", "done"] and needle in events[0]["message"]


class _AsyncStream(httpx.AsyncByteStream):
    """Flux de réponse asynchrone qui peut envoyer un préfixe puis lever une erreur réseau."""

    def __init__(self, prefix: bytes = b"", exc: Exception | None = None) -> None:
        self._prefix, self._exc = prefix, exc

    async def __aiter__(self):
        if self._prefix:
            yield self._prefix
        if self._exc:
            raise self._exc

    async def aclose(self) -> None:
        pass


def _sse_bytes(*chunks) -> bytes:
    return "".join(f"data: {json.dumps(c)}\n\n" for c in chunks).encode()


def test_missing_base_url(monkeypatch):
    monkeypatch.setenv("IMME_PROVIDER", "openai_compat")
    monkeypatch.setenv("IMME_OPENAI_BASE_URL", "")
    config.get_settings.cache_clear()
    with pytest.raises(ProviderError):
        OpenAICompatProvider(config.get_settings())


def test_history_conversion_drops_thinking_and_keeps_order():
    history = [
        {"role": "user", "content": [{"type": "text", "text": "q"}]},
        {"role": "assistant", "content": [{"type": "thinking", "thinking": "", "signature": "s"},
                                          {"type": "tool_use", "id": "a", "name": "echo", "input": {"text": "x"}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "a", "content": "r"}]},
        {"role": "assistant", "content": [{"type": "text", "text": "fin"}]},
    ]
    out = to_openai_messages(history, "SYS")
    assert [m["role"] for m in out] == ["system", "user", "assistant", "tool", "assistant"]
    assert "thinking" not in json.dumps(out)


def _dropping(headers={"content-type": "text/event-stream"}, prefix=b"", exc=None):
    return httpx.Response(200, stream=_AsyncStream(prefix, exc), headers=headers)


def test_retry_when_stream_drops_before_any_token(settings):
    """Coupure avant le 1er token : on relance, et la 2e tentative réussit."""
    attempts = {"n": 0}

    def handler(request):
        attempts["n"] += 1
        if attempts["n"] == 1:
            return _dropping(exc=httpx.ReadError("coupé avant le 1er octet"))
        return sse(delta(content="ok"), delta(finish="stop"))

    _, events = run(OpenAICompatProvider(settings, httpx.MockTransport(handler)), [])
    assert attempts["n"] == 2
    assert types(events) == ["text", "done"]


def test_no_retry_once_text_emitted(settings):
    """Coupure APRÈS avoir affiché du texte : message clair, pas de rejeu silencieux."""
    transport = httpx.MockTransport(
        lambda r: _dropping(prefix=_sse_bytes(delta(content="x"), delta(content="x")),
                            exc=httpx.ReadError("flux coupé")))
    _, events = run(OpenAICompatProvider(settings, transport), [])
    assert [e["type"] for e in events] == ["text", "text", "error", "done"]
    assert "interrompue en cours" in events[-2]["message"]


def test_gives_up_after_three_failed_connects(settings):
    attempts = {"n": 0}

    def always_boom(request):
        attempts["n"] += 1
        return _dropping(exc=httpx.ConnectError("injoignable"))

    _, events = run(OpenAICompatProvider(settings, httpx.MockTransport(always_boom)), [])
    assert attempts["n"] == 3
    assert types(events) == ["error", "done"] and "3 tentatives" in events[0]["message"]
