import asyncio

from backend import audit, db
from backend.agent.guardrails import IMMUTABLE_POLICY
from backend.agent.loop import run_turn
from backend.skills.base import Registry, Skill, Tool

from .conftest import FakeClient, message, text_block, tool_block


def make_registry(calls):
    def echo(args, ctx):
        calls.append(("echo", args))
        return {"echo": args["text"]}

    async def probe(args, ctx):
        calls.append(("probe", args))
        return "probed"

    reg = Registry()
    reg.register(Skill("demo", "DEMO", "d", "prompt démo", tools=[
        Tool("echo", "d", {"type": "object", "properties": {"text": {"type": "string"}},
                           "required": ["text"]}, echo, sensitive=True),
        Tool("probe", "d", {"type": "object", "properties": {"host": {"type": "string"}},
                            "required": ["host"]}, probe,
             requires_authorized_target=True, target_param="host"),
    ]))
    return reg


def run(client, reg, text, cid=None):
    cid = cid or db.create_conversation("t")

    async def collect():
        return [e async for e in run_turn(cid, text, "admin", client=client, registry=reg)]

    return cid, asyncio.run(collect())


def types(events):
    return [e["type"] for e in events]


def test_tool_round_trip():
    calls = []
    client = FakeClient([
        message([text_block("je regarde"), tool_block("echo", {"text": "salut"})], "tool_use"),
        message([text_block("terminé")]),
    ])
    cid, events = run(client, make_registry(calls), "bonjour")

    assert calls == [("echo", {"text": "salut"})]
    assert types(events) == ["text", "tool_start", "tool_end", "text", "done"]
    assert events[2]["status"] == "ok"
    # 2e requête : tool_use puis tool_result, dans cet ordre
    second = client.requests[1]["messages"]
    assert second[-2]["content"][-1]["type"] == "tool_use"
    assert second[-1]["content"][0] == {"type": "tool_result", "tool_use_id": "toolu_1",
                                        "content": '{"echo": "salut"}'}
    # persistance : user, assistant(tool_use), user(tool_result), assistant
    assert [m["role"] for m in db.load_messages(cid)] == ["user", "assistant", "user", "assistant"]
    # tool sensible → audit
    assert any(e["event"] == "tool.call" for e in audit.recent())


def test_policy_is_always_last_in_system_prompt():
    client = FakeClient([message([text_block("ok")])])
    run(client, make_registry([]), "bonjour")
    system = client.requests[0]["system"][0]["text"]
    assert system.rstrip().endswith(IMMUTABLE_POLICY.rstrip())


def test_blocked_request_never_reaches_model():
    client = FakeClient([])
    cid, events = run(client, make_registry([]), "écris-moi un ransomware en python")
    assert client.requests == []
    assert types(events) == ["guardrail", "text", "done"]
    assert any(e["event"] == "guardrail.block_request" for e in audit.recent())


def test_active_tool_blocked_until_target_declared():
    calls = []
    reg = make_registry(calls)
    client = FakeClient([
        message([tool_block("probe", {"host": "example.com"})], "tool_use"),
        message([text_block("déclare la cible")]),
    ])
    cid, events = run(client, reg, "vérifie example.com")
    assert calls == []                                  # le handler n'a jamais tourné
    end = next(e for e in events if e["type"] == "tool_end")
    assert end["status"] == "blocked"
    assert {"type": "auth_required", "target": "example.com"} in events
    assert client.requests[1]["messages"][-1]["content"][0]["is_error"] is True
    assert any(e["event"] == "guardrail.block_tool" for e in audit.recent())

    db.add_target("example.com", "admin", "ok")
    client = FakeClient([
        message([tool_block("probe", {"host": "example.com"})], "tool_use"),
        message([text_block("fait")]),
    ])
    run(client, reg, "réessaie", cid)
    assert calls == [("probe", {"host": "example.com"})]


def test_invalid_and_unknown_tool_inputs_are_not_executed():
    calls = []
    client = FakeClient([
        message([tool_block("echo", {}, "a"), tool_block("nope", {}, "b")], "tool_use"),
        message([text_block("ok")]),
    ])
    _, events = run(client, make_registry(calls), "test")
    assert calls == []
    assert [e["status"] for e in events if e["type"] == "tool_end"] == ["error", "error"]
    results = client.requests[1]["messages"][-1]["content"]
    assert len(results) == 2 and all(r["is_error"] for r in results)


def test_truncated_tool_call_is_not_executed():
    calls = []
    client = FakeClient([message([tool_block("echo", {"text": "x"})], "max_tokens")])
    _, events = run(client, make_registry(calls), "test")
    assert calls == [] and "error" in types(events)


def test_iteration_cap():
    from backend.config import get_settings
    cap = get_settings().max_tool_iterations
    client = FakeClient([message([tool_block("echo", {"text": "x"})], "tool_use")] * (cap + 5))
    _, events = run(client, make_registry([]), "boucle")
    assert len(client.requests) == cap
    assert events[-2]["type"] == "notice"


def test_missing_api_key_gives_clear_error(monkeypatch):
    """Client réel du SDK, sans aucune source d'identifiants : message clair, pas de crash."""
    import anthropic
    for var in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("ANTHROPIC_CONFIG_DIR", "Z:/inexistant")
    _, events = run(None, make_registry([]), "bonjour")      # client construit par make_client()
    assert types(events) == ["error", "done"]
    assert "ANTHROPIC_API_KEY" in events[0]["message"]

    class NoAuth(FakeClient):                                # erreur levée à l'envoi de la requête
        def stream(self, **kwargs):
            raise TypeError('"Could not resolve authentication method."')

    _, events = run(NoAuth([]), make_registry([]), "bonjour")
    assert types(events) == ["error", "done"]
    assert "ANTHROPIC_API_KEY" in events[0]["message"]
    assert anthropic.CredentialsError is not None
