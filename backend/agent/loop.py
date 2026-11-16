"""Boucle d'agent : message → modèle → tools (via garde-fous) → synthèse.

run_turn() est un générateur asynchrone d'événements, relayés tels quels au navigateur
en SSE. Types d'événements : text, tool_start, tool_end, auth_required, guardrail,
notice, error, done.

Le modèle est appelé à travers un fournisseur (voir providers.py) ; les garde-fous et
l'exécution des tools sont ici, donc identiques quel que soit le fournisseur.
"""
from __future__ import annotations

import asyncio
import inspect
import json
import re
import time
import uuid
from typing import Any, AsyncIterator

from .. import audit, db
from ..config import get_settings
from ..skills.base import Registry, Tool, ToolContext, get_registry, validate_input
from . import guardrails
from .prompts import build_system_prompt
from .providers import ProviderError, TurnResult, make_provider

MAX_RESULT_CHARS = 60_000

# Champs dont la valeur ne doit jamais apparaître dans un résumé ni dans l'audit.
_SECRET_FIELD = re.compile(r"pass|pwd|secret|token|key|otp|code|cvv|card|carte|numero", re.I)


def _mask_fields(value: Any) -> Any:
    """Masque les valeurs des champs qui ressemblent à un secret (pour l'affichage/audit)."""
    if isinstance(value, dict):
        return {k: ("•••" if _SECRET_FIELD.search(str(k)) and v else _mask_fields(v))
                for k, v in value.items()}
    if isinstance(value, list):
        return [_mask_fields(v) for v in value]
    return value


def _action_summary(tool: Tool, args: dict) -> str:
    """Phrase courte décrivant l'action sortante en attente, secrets masqués."""
    target = args.get("url") or args.get(tool.target_param or "") or ""
    masked = _mask_fields({k: v for k, v in args.items() if k not in ("url",)})
    detail = ", ".join(f"{k}={v}" for k, v in masked.items()) if masked else ""
    return f"{tool.name} → {target}" + (f" ({detail})" if detail else "")


def _preview(value: Any, limit: int = 240) -> Any:
    """Version courte d'une entrée de tool pour l'affichage console."""
    if isinstance(value, str):
        return value if len(value) <= limit else value[:limit] + f"… [{len(value)} car.]"
    if isinstance(value, dict):
        return {k: _preview(v, limit) for k, v in value.items()}
    return value


def _to_text(result: Any) -> str:
    text = result if isinstance(result, str) else json.dumps(result, ensure_ascii=False, default=str)
    if len(text) > MAX_RESULT_CHARS:
        text = text[:MAX_RESULT_CHARS] + f"\n[RÉSULTAT TRONQUÉ : {len(text)} caractères au total]"
    return text


async def run_tool_handler(tool: Tool, skill_name: str, args: dict, ctx: ToolContext) -> tuple[str, str]:
    """Exécute le handler d'un tool (sync ou async). Renvoie (status, contenu texte).

    Partagé entre la boucle d'agent et la validation d'une action sortante (API) : le même
    chemin d'exécution, donc le même audit, quel que soit le déclencheur.
    """
    status = "ok"
    try:
        if inspect.iscoroutinefunction(tool.handler):
            result = await tool.handler(args, ctx)
        else:
            result = await asyncio.to_thread(tool.handler, args, ctx)
        content = _to_text(result)
    except Exception as exc:  # l'erreur est renvoyée au modèle, pas à l'utilisateur
        status, content = "error", f"Erreur du tool : {type(exc).__name__}: {exc}"
    if tool.sensitive or tool.requires_authorized_target or tool.requires_confirmation or status == "error":
        audit.log("tool.call", ctx.actor,
                  {"tool": tool.name, "skill": skill_name, "status": status,
                   "input": _mask_fields(args)}, ctx.conversation_id)
    return status, content


async def _execute_tool(block: Any, registry: Registry, ctx: ToolContext) -> tuple[dict, dict, dict | None]:
    """Exécute un tool_use. Renvoie (tool_result pour l'API, événement tool_end, événement annexe).

    L'événement annexe est None, un auth_required (cible à déclarer) ou un confirm_required
    (action sortante mise en file d'attente)."""
    started = time.perf_counter()
    found = registry.find_tool(block.name)
    status, extra = "ok", None

    if found is None:
        status, content = "error", f"Tool inconnu : {block.name}"
    else:
        skill, tool = found
        problem = validate_input(tool.input_schema, block.input)
        if problem:
            status, content = "error", f"Entrée invalide ({problem})."
        else:
            verdict = guardrails.authorize_tool_call(tool, block.input)   # passage obligé
            if not verdict.allowed:
                status, content = "blocked", verdict.message
                extra = {"type": "auth_required", "target": verdict.auth_required_target}
                audit.log("guardrail.block_tool", ctx.actor,
                          {"tool": tool.name, "rule": verdict.rule, "input": _mask_fields(block.input)},
                          ctx.conversation_id)
            elif tool.requires_confirmation:
                # Action sortante : jamais exécutée par le modèle. Mise en file, l'utilisateur valide.
                action_id = uuid.uuid4().hex[:12]
                summary = _action_summary(tool, block.input)
                db.create_pending_action(action_id, tool.name, summary, block.input,
                                         ctx.actor, ctx.conversation_id)
                audit.log("action.queued", ctx.actor,
                          {"id": action_id, "tool": tool.name, "summary": summary}, ctx.conversation_id)
                status = "pending"
                content = (f"⏸ Action « {summary} » mise en file d'attente (id {action_id}). Elle ne "
                           "sera exécutée qu'après validation de l'utilisateur dans le panneau ACTIONS. "
                           "Ne relance pas ce tool : explique à l'utilisateur ce qui sera fait une fois validé.")
                extra = {"type": "confirm_required", "id": action_id, "tool": tool.name, "summary": summary}
            else:
                status, content = await run_tool_handler(tool, skill.name, block.input, ctx)

    api_result = {"type": "tool_result", "tool_use_id": block.id, "content": content}
    if status not in ("ok", "pending"):
        api_result["is_error"] = True
    event = {"type": "tool_end", "id": block.id, "name": block.name, "status": status,
             "duration_ms": int((time.perf_counter() - started) * 1000),
             "preview": _preview(content, 400)}
    return api_result, event, extra


async def run_turn(conversation_id: str, user_text: str, actor: str,
                   client: Any | None = None, registry: Registry | None = None,
                   provider: Any | None = None) -> AsyncIterator[dict[str, Any]]:
    settings = get_settings()
    registry = registry or get_registry()
    ctx = ToolContext(actor=actor, conversation_id=conversation_id)

    # Garde-fou n°1 : une demande bloquée n'atteint jamais le modèle.
    verdict = guardrails.screen_user_message(user_text)
    if not verdict.allowed:
        audit.log("guardrail.block_request", actor, {"rule": verdict.rule, "message": user_text},
                  conversation_id)
        db.add_message(conversation_id, "user", [{"type": "text", "text": user_text}])
        db.add_message(conversation_id, "assistant", [{"type": "text", "text": verdict.message}])
        yield {"type": "guardrail", "rule": verdict.rule}
        yield {"type": "text", "delta": verdict.message}
        yield {"type": "done"}
        return

    db.add_message(conversation_id, "user", [{"type": "text", "text": user_text}])
    messages = db.load_messages(conversation_id)

    try:
        provider = provider or make_provider(settings, client)
    except ProviderError as exc:
        yield {"type": "error", "message": str(exc)}
        yield {"type": "done"}
        return
    system = build_system_prompt(registry, db.recent_memories(settings.memory_context_limit))
    tools = registry.api_tools()

    iteration = 0
    while iteration < settings.max_tool_iterations:
        result: TurnResult | None = None
        try:
            async for kind, payload in provider.stream_turn(messages, system, tools):
                if kind == "text":
                    yield {"type": "text", "delta": payload}
                else:
                    result = payload
        except ProviderError as exc:
            yield {"type": "error", "message": str(exc)}
            break
        if result is None:
            yield {"type": "error", "message": "Le fournisseur n'a renvoyé aucune réponse."}
            break

        iteration += 1
        content, tool_uses = result.content, result.tool_uses

        if result.stop == "refusal":
            audit.log("model.refusal", actor, {}, conversation_id)
            note = "\n\n⛔ Le modèle a décliné cette demande (filtre de sécurité)."
            yield {"type": "text", "delta": note}
            texts = [b for b in content if b["type"] == "text"]
            db.add_message(conversation_id, "assistant", texts + [{"type": "text", "text": note.strip()}])
            break

        if result.stop == "pause_turn":
            db.add_message(conversation_id, "assistant", content)
            messages.append({"role": "assistant", "content": content})
            continue

        if not tool_uses:
            if result.stop == "max_tokens":
                yield {"type": "notice", "message": "Réponse coupée : limite de tokens atteinte."}
            if content:
                db.add_message(conversation_id, "assistant", content)
            else:
                yield {"type": "notice", "message": "Le modèle a renvoyé une réponse vide."}
            break

        if result.stop == "max_tokens":
            # Une entrée de tool tronquée peut ressembler à un objet valide : on ne l'exécute pas.
            yield {"type": "error", "message": "Appel de tool tronqué (limite de tokens). Reformule ou réduis l'entrée."}
            break

        for block in tool_uses:
            found = registry.find_tool(block.name)
            yield {"type": "tool_start", "id": block.id, "name": block.name,
                   "skill": found[0].title if found else "?", "input": _preview(block.input)}

        # Exécution en parallèle, résultats renvoyés dans UN seul message utilisateur.
        outcomes = await asyncio.gather(*(_execute_tool(b, registry, ctx) for b in tool_uses))
        results = []
        for api_result, end_event, extra in outcomes:
            results.append(api_result)
            yield end_event
            if extra:
                yield extra

        # Les deux moitiés du tour sont écrites ensemble : jamais de tool_use sans tool_result.
        db.add_message(conversation_id, "assistant", content)
        db.add_message(conversation_id, "user", results)
        messages.append({"role": "assistant", "content": content})
        messages.append({"role": "user", "content": results})
    else:
        yield {"type": "notice", "message": "Nombre maximal d'étapes atteint pour ce tour."}

    yield {"type": "done"}
