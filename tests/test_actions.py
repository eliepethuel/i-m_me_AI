"""Porte de validation des actions sortantes : mise en file côté boucle, résolution côté API."""
import asyncio

from fastapi.testclient import TestClient

from backend import audit, db
from backend.agent.loop import run_turn
from backend.main import app
from backend.skills.base import Registry, Skill, Tool

from .conftest import FakeClient, message, text_block, tool_block


def _registry_with_outgoing(calls):
    def send(args, ctx):
        calls.append(args)          # ne doit JAMAIS être appelé tant que non validé
        return {"sent": True}

    reg = Registry()
    reg.register(Skill("demo", "DEMO", "d", "p", tools=[
        Tool("send_it", "action sortante", {"type": "object",
             "properties": {"url": {"type": "string"}, "fields": {"type": "object"}}, "required": ["url"]},
             send, sensitive=True, requires_confirmation=True),
    ]))
    return reg


def test_outgoing_action_is_queued_not_executed():
    calls = []
    cid = db.create_conversation("t")
    client = FakeClient([
        message([tool_block("send_it", {"url": "https://x.example/r", "fields": {"user": "elie"}})], "tool_use"),
        message([text_block("en attente de ta validation")]),
    ])

    async def collect():
        return [e async for e in run_turn(cid, "inscris-moi", "admin", client=client, registry=_registry_with_outgoing(calls))]

    events = asyncio.run(collect())
    assert calls == []                                            # handler jamais exécuté
    end = next(e for e in events if e["type"] == "tool_end")
    assert end["status"] == "pending"
    confirm = next(e for e in events if e["type"] == "confirm_required")
    assert confirm["tool"] == "send_it"
    pending = db.list_pending_actions()
    assert len(pending) == 1 and pending[0]["id"] == confirm["id"]
    # le tool_result renvoyé au modèle n'est pas une erreur (le modèle enchaîne normalement)
    assert client.requests[1]["messages"][-1]["content"][0].get("is_error") is None
    assert any(e["event"] == "action.queued" for e in audit.recent())


def _login(client):
    client.post("/api/login", json={"username": "admin", "password": "correct-password",
                                    "master_key": "correct-master-key"})


def test_api_reject_does_not_execute():
    cid = db.create_conversation("t")
    db.create_pending_action("act1", "memory_save", "memory_save → note",
                             {"content": "ne pas enregistrer"}, "admin", cid)
    with TestClient(app) as client:
        _login(client)
        assert len(client.get("/api/actions").json()) == 1
        res = client.post("/api/actions/act1/resolve", json={"approve": False})
        assert res.json()["status"] == "rejected"
    assert db.count_memories() == 0
    assert db.get_pending_action("act1")["status"] == "rejected"


def test_api_approve_executes_and_traces_in_conversation():
    cid = db.create_conversation("t")
    db.create_pending_action("act2", "memory_save", "memory_save → note",
                             {"content": "fait durable à retenir"}, "admin", cid)
    with TestClient(app) as client:
        _login(client)
        res = client.post("/api/actions/act2/resolve", json={"approve": True})
        body = res.json()
        assert body["status"] == "approved" and body["result_status"] == "ok"
        # 409 si on rejoue une action déjà traitée
        assert client.post("/api/actions/act2/resolve", json={"approve": True}).status_code == 409
        assert client.post("/api/actions/inconnue/resolve", json={"approve": True}).status_code == 404

    assert db.count_memories() == 1                               # le tool a bien tourné
    note = db.load_messages(cid)[-1]
    assert note["role"] == "user" and "ACTION VALIDÉE" in note["content"][0]["text"]
    assert any(e["event"] == "action.approved" for e in audit.recent())
