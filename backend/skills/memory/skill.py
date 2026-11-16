"""MEMORY : mémoire persistante entre les sessions.

L'agent enregistre de lui-même les faits durables (actifs de l'utilisateur, pile technique,
préférences, décisions, conclusions d'audit, points à suivre) et les retrouve plus tard. Les
souvenirs récents sont réinjectés automatiquement dans le prompt système à chaque session
(voir backend/agent/prompts.py), ce qui donne à l'agent une continuité d'une conversation à
l'autre sans que l'utilisateur ait à tout rappeler.

Le stockage est local (table `memory` de la base SQLite). Aucun secret ne doit y être écrit en
clair : la politique immuable et le prompt l'interdisent.
"""
from __future__ import annotations

from typing import Any

from ... import db
from ..base import Skill, Tool, ToolContext

MAX_CONTENT = 2_000


def memory_save(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    content = args["content"].strip()
    if not content:
        return {"error": "Contenu vide."}
    if len(content) > MAX_CONTENT:
        return {"error": f"Souvenir trop long ({len(content)} car., max {MAX_CONTENT}). Résume-le."}
    tags = (args.get("tags") or "").strip()[:200]
    mem_id = db.add_memory(content, tags)
    return {"saved": True, "id": mem_id, "total": db.count_memories()}


def memory_recall(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    query = (args.get("query") or "").strip()
    if query:
        rows = db.search_memories(query)
        return {"query": query, "count": len(rows), "memories": rows}
    rows = db.recent_memories(50)
    return {"query": None, "count": len(rows), "memories": rows,
            "note": "Souvenirs les plus récents ; fournis « query » pour une recherche ciblée."}


def memory_forget(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    removed = db.delete_memory(int(args["id"]))
    return {"forgotten": removed, "id": int(args["id"]),
            **({} if removed else {"error": "Aucun souvenir avec cet identifiant."})}


SKILL = Skill(
    name="memory",
    title="MEMORY",
    description="Mémoire persistante entre sessions : l'agent retient faits, cibles, décisions et points à suivre.",
    system_prompt="""\
Tu disposes d'une mémoire durable entre les sessions. Les souvenirs récents te sont déjà rappelés
dans la section « Souvenirs enregistrés » du prompt ; tu n'as donc pas à appeler memory_recall pour
les faits courants.
- memory_save : à utiliser de ta propre initiative dès qu'un fait sera utile plus tard (un actif ou
  une cible de l'utilisateur, sa pile technique, une préférence, une décision, la conclusion d'un
  audit, une tâche à reprendre). Écris une phrase factuelle et autoportante ; ajoute des tags courts
  séparés par des virgules. N'enregistre jamais de secret en clair (mot de passe, clé, jeton).
- memory_recall : pour retrouver un souvenir ancien non présent dans le rappel, avec un mot-clé.
- memory_forget : pour supprimer un souvenir devenu faux ou obsolète (donne son id, affiché « #id »).
Évite les doublons : si un fait a changé, enregistre la version à jour et oublie l'ancienne.""",
    tools=[
        Tool(
            name="memory_save",
            description="Enregistre durablement un fait utile pour les prochaines sessions (sans secret en clair).",
            input_schema={
                "type": "object",
                "properties": {
                    "content": {"type": "string", "description": "Le fait à retenir, phrase factuelle autoportante."},
                    "tags": {"type": "string", "description": "Mots-clés courts séparés par des virgules (optionnel)."},
                },
                "required": ["content"],
            },
            handler=memory_save,
        ),
        Tool(
            name="memory_recall",
            description="Retrouve des souvenirs : recherche par mot-clé si « query » est fourni, sinon les plus récents.",
            input_schema={
                "type": "object",
                "properties": {"query": {"type": "string", "description": "Mot-clé de recherche (optionnel)."}},
            },
            handler=memory_recall,
        ),
        Tool(
            name="memory_forget",
            description="Supprime un souvenir devenu faux ou obsolète, par son identifiant.",
            input_schema={
                "type": "object",
                "properties": {"id": {"type": "integer", "description": "Identifiant du souvenir (affiché « #id »)."}},
                "required": ["id"],
            },
            handler=memory_forget,
        ),
    ],
)
