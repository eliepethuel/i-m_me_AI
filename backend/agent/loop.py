"""Boucle d'agent : message → modèle → tools (via garde-fous) → synthèse.

run_turn() est un générateur asynchrone d'événements, relayés tels quels au navigateur
en SSE. Types d'événements : text, tool_start, tool_end, auth_required, guardrail,
notice, error, done.
"""
from __future__ import annotations

import asyncio
import inspect
import json
import time
from typing import Any, AsyncIterator

import anthropic

from .. import audit, db
from ..config import get_settings
from ..skills.base import Registry, ToolContext, get_registry, validate_input
from . import guardrails
from .prompts import build_system_prompt

MAX_RESULT_CHARS = 60_000
FALLBACK_BETA = "server-side-fallback-2026-07-01"
NO_KEY_MESSAGE = ("Aucun identifiant Anthropic trouvé : lance « ant auth login », ou renseigne "
                  "ANTHROPIC_API_KEY dans .env, puis relance le serveur.")


def _serialize_block(block: Any) -> dict[str, Any]:
    """Bloc de réponse → dict rejouable tel quel dans l'historique."""
    kind = block.type
    if kind == "text":
        return {"type": "text", "text": block.text}
    if kind == "tool_use":
        return {"type": "tool_use", "id": block.id, "name": block.name, "input": block.input}
    if kind == "thinking":   # à renvoyer inchangé (signature comprise)
        return {"type": "thinking", "thinking": block.thinking, "signature": block.signature}
    if kind == "redacted_thinking":
        return {"type": "redacted_thinking", "data": block.data}
    return block.model_dump(mode="json", exclude_none=True, by_alias=True)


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


def make_client() -> anthropic.AsyncAnthropic:
    key = get_settings().anthropic_api_key
    return anthropic.AsyncAnthropic(api_key=key) if key else anthropic.AsyncAnthropic()


async def _execute_tool(block: Any, registry: Registry, ctx: ToolContext) -> tuple[dict, dict, str | None]:
    """Exécute un tool_use. Renvoie (tool_result pour l'API, événement tool_end, cible à autoriser)."""
    started = time.perf_counter()
    found = registry.find_tool(block.name)
    status, auth_target = "ok", None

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
                status, content, auth_target = "blocked", verdict.message, verdict.auth_required_target
                audit.log("guardrail.block_tool", ctx.actor,
                          {"tool": tool.name, "rule": verdict.rule, "input": block.input},
                          ctx.conversation_id)
            else:
                try:
                    if inspect.iscoroutinefunction(tool.handler):
                        result = await tool.handler(block.input, ctx)
                    else:
                        result = await asyncio.to_thread(tool.handler, block.input, ctx)
                    content = _to_text(result)
                except Exception as exc:  # l'erreur est renvoyée au modèle, pas à l'utilisateur
                    status, content = "error", f"Erreur du tool : {type(exc).__name__}: {exc}"
                if tool.sensitive or tool.requires_authorized_target or status == "error":
                    audit.log("tool.call", ctx.actor,
                              {"tool": tool.name, "skill": skill.name, "status": status,
                               "input": block.input}, ctx.conversation_id)

    api_result = {"type": "tool_result", "tool_use_id": block.id, "content": content}
    if status != "ok":
        api_result["is_error"] = True
    event = {"type": "tool_end", "id": block.id, "name": block.name, "status": status,
             "duration_ms": int((time.perf_counter() - started) * 1000),
             "preview": _preview(content, 400)}
    return api_result, event, auth_target


async def run_turn(conversation_id: str, user_text: str, actor: str,
                   client: Any | None = None, registry: Registry | None = None
                   ) -> AsyncIterator[dict[str, Any]]:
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
        client = client or make_client()
    except (TypeError, anthropic.CredentialsError, anthropic.AnthropicError):
        yield {"type": "error", "message": NO_KEY_MESSAGE}
        yield {"type": "done"}
        return
    params: dict[str, Any] = {
        "model": settings.model,
        "max_tokens": settings.max_tokens,
        "system": [{"type": "text", "text": build_system_prompt(registry),
                    "cache_control": {"type": "ephemeral"}}],
        "tools": registry.api_tools(),
        "thinking": {"type": "adaptive"},
        "output_config": {"effort": settings.effort},
    }
    if settings.enable_fallbacks:
        api = client.beta.messages
        params |= {"betas": [FALLBACK_BETA], "fallbacks": "default"}
    else:
        api = client.messages

    json_retries = 0
    iteration = 0
    while iteration < settings.max_tool_iterations:
        try:
            async with api.stream(messages=messages, **params) as stream:
                async for event in stream:
                    if event.type == "text":
                        yield {"type": "text", "delta": event.text}
                response = await stream.get_final_message()
            json_retries = 0
        except ValueError:
            # Entrée de tool illisible pendant le streaming : on rejoue le tour (borné).
            json_retries += 1
            if json_retries > 2:
                yield {"type": "error", "message": "Entrée de tool illisible à plusieurs reprises."}
                break
            continue
        except (TypeError, anthropic.CredentialsError) as exc:
            # Le SDK lève l'une ou l'autre quand il ne trouve aucune source d'identifiants.
            if isinstance(exc, TypeError) and "authentication" not in str(exc).lower():
                raise
            yield {"type": "error", "message": NO_KEY_MESSAGE}
            break
        except anthropic.AuthenticationError:
            yield {"type": "error", "message": "Clé API Anthropic absente ou invalide (ANTHROPIC_API_KEY dans .env)."}
            break
        except anthropic.RateLimitError:
            yield {"type": "error", "message": "Limite de débit de l'API atteinte. Réessaie dans un instant."}
            break
        except anthropic.APIStatusError as exc:
            body = exc.body if isinstance(exc.body, dict) else {}
            detail = (body.get("error") or {}).get("message") or exc.message
            if "credit balance" in detail.lower():
                detail = ("le compte Anthropic n'a pas de crédit API. Ajoute du crédit sur "
                          "https://platform.claude.com/settings/billing puis renvoie ton message.")
            yield {"type": "error", "message": f"Erreur de l'API Anthropic ({exc.status_code}) : {detail}"}
            break
        except anthropic.APIConnectionError:
            yield {"type": "error", "message": "Impossible de joindre l'API Anthropic (réseau)."}
            break
        except anthropic.AnthropicError as exc:   # ex. aucune source d'identifiants trouvée
            yield {"type": "error", "message": f"Client Anthropic : {exc}"}
            break

        iteration += 1
        content = [_serialize_block(b) for b in response.content]
        tool_uses = [b for b in response.content if b.type == "tool_use"]

        if response.stop_reason == "refusal":
            audit.log("model.refusal", actor, {}, conversation_id)
            note = "\n\n⛔ Le modèle a décliné cette demande (filtre de sécurité)."
            yield {"type": "text", "delta": note}
            texts = [b for b in content if b["type"] == "text"]
            db.add_message(conversation_id, "assistant", texts + [{"type": "text", "text": note.strip()}])
            break

        if response.stop_reason == "pause_turn":
            db.add_message(conversation_id, "assistant", content)
            messages.append({"role": "assistant", "content": content})
            continue

        if not tool_uses:
            if response.stop_reason == "max_tokens":
                yield {"type": "notice", "message": "Réponse coupée : limite de tokens atteinte."}
            if content:
                db.add_message(conversation_id, "assistant", content)
            break

        if response.stop_reason == "max_tokens":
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
        for api_result, end_event, auth_target in outcomes:
            results.append(api_result)
            yield end_event
            if auth_target:
                yield {"type": "auth_required", "target": auth_target}

        # Les deux moitiés du tour sont écrites ensemble : jamais de tool_use sans tool_result.
        db.add_message(conversation_id, "assistant", content)
        db.add_message(conversation_id, "user", results)
        messages.append({"role": "assistant", "content": content})
        messages.append({"role": "user", "content": results})
    else:
        yield {"type": "notice", "message": "Nombre maximal d'étapes atteint pour ce tour."}

    yield {"type": "done"}
