"""Mémoire persistante : base, tools du skill, injection dans le prompt système."""
from backend import db
from backend.agent.guardrails import IMMUTABLE_POLICY
from backend.agent.prompts import build_system_prompt
from backend.skills.base import Registry, ToolContext
from backend.skills.memory.skill import SKILL, memory_forget, memory_recall, memory_save

CTX = ToolContext("admin", "c")


def test_save_recall_forget_round_trip():
    out = memory_save({"content": "L'utilisateur gère le serveur web srv-01.", "tags": "actif,infra"}, CTX)
    assert out["saved"] and out["total"] == 1
    mem_id = out["id"]

    recent = memory_recall({}, CTX)
    assert recent["count"] == 1 and recent["memories"][0]["content"].startswith("L'utilisateur gère")

    memory_save({"content": "Pile : FastAPI + SQLite."}, CTX)
    hit = memory_recall({"query": "sqlite"}, CTX)
    assert hit["count"] == 1 and "SQLite" in hit["memories"][0]["content"]

    assert memory_forget({"id": mem_id}, CTX)["forgotten"] is True
    assert memory_forget({"id": mem_id}, CTX)["forgotten"] is False   # déjà supprimé
    assert db.count_memories() == 1


def test_empty_and_oversized_are_rejected():
    assert "error" in memory_save({"content": "   "}, CTX)
    assert "error" in memory_save({"content": "x" * 5000}, CTX)
    assert db.count_memories() == 0


def test_memories_are_injected_into_system_prompt_before_policy():
    db.add_memory("Cible déclarée : exemple.com", "cible")
    reg = Registry()
    reg.register(SKILL)
    system = build_system_prompt(reg, db.recent_memories(24))
    assert "# Souvenirs enregistrés" in system
    assert "exemple.com" in system
    # la politique immuable reste toujours en dernier
    assert system.rstrip().endswith(IMMUTABLE_POLICY.rstrip())


def test_no_memories_means_no_memory_section():
    reg = Registry()
    reg.register(SKILL)
    assert "# Souvenirs enregistrés" not in build_system_prompt(reg, [])
