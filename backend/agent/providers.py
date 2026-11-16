"""Fournisseurs de modèle. La boucle d'agent ne connaît que cette interface :

    async for kind, payload in provider.stream_turn(messages, system, tools):
        kind == "text"   → payload est un fragment de texte à afficher
        kind == "final"  → payload est un TurnResult (dernier élément)

L'historique est toujours stocké au format de blocs Anthropic (format pivot). Chaque
fournisseur le convertit vers son propre format à l'envoi.

- AnthropicProvider      : API Anthropic (SDK officiel).
- OpenAICompatProvider   : tout service exposant /chat/completions au format OpenAI
                           (Gemini, Groq, OpenRouter, Ollama, LM Studio…).

Les garde-fous ne dépendent pas du fournisseur : ils s'appliquent dans la boucle.
"""
from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any, AsyncIterator

import anthropic
import httpx

from ..config import Settings

FALLBACK_BETA = "server-side-fallback-2026-07-01"
NO_KEY_MESSAGE = ("Aucun identifiant Anthropic trouvé : lance « ant auth login », ou renseigne "
                  "ANTHROPIC_API_KEY dans .env, puis relance le serveur.")


class ProviderError(Exception):
    """Erreur présentable telle quelle à l'utilisateur."""


@dataclass
class TurnResult:
    content: list[dict[str, Any]]                      # blocs au format pivot, à stocker
    tool_uses: list[Any] = field(default_factory=list)  # objets avec .id .name .input
    stop: str = "end_turn"                              # end_turn | tool_use | max_tokens | refusal | pause_turn


# ------------------------------------------------------------------ Anthropic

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


class AnthropicProvider:
    def __init__(self, settings: Settings, client: Any | None = None) -> None:
        self.settings = settings
        try:
            self.client = client or (anthropic.AsyncAnthropic(api_key=settings.anthropic_api_key)
                                     if settings.anthropic_api_key else anthropic.AsyncAnthropic())
        except (TypeError, anthropic.CredentialsError, anthropic.AnthropicError) as exc:
            raise ProviderError(NO_KEY_MESSAGE) from exc

    async def stream_turn(self, messages: list[dict], system: str, tools: list[dict]
                          ) -> AsyncIterator[tuple[str, Any]]:
        s = self.settings
        params: dict[str, Any] = {
            "model": s.model,
            "max_tokens": s.max_tokens,
            "system": [{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
            "tools": [{**t, "eager_input_streaming": True} for t in tools],
            "thinking": {"type": "adaptive"},
            "output_config": {"effort": s.effort},
        }
        if s.enable_fallbacks:
            api = self.client.beta.messages
            params |= {"betas": [FALLBACK_BETA], "fallbacks": "default"}
        else:
            api = self.client.messages

        # Champs propres à d'autres fournisseurs (historique mixte) : l'API Anthropic les refuserait.
        messages = [{**m, "content": [{k: v for k, v in b.items() if k != "extra_content"} for b in m["content"]]}
                    for m in messages]
        response = None
        for attempt in range(3):
            try:
                async with api.stream(messages=messages, **params) as stream:
                    async for event in stream:
                        if event.type == "text":
                            yield "text", event.text
                    response = await stream.get_final_message()
                break
            except ValueError as exc:
                # Entrée de tool illisible pendant le streaming : on rejoue le tour (borné).
                if attempt == 2:
                    raise ProviderError("Entrée de tool illisible à plusieurs reprises.") from exc
            except (TypeError, anthropic.CredentialsError) as exc:
                # Le SDK lève l'une ou l'autre quand il ne trouve aucune source d'identifiants.
                if isinstance(exc, TypeError) and "authentication" not in str(exc).lower():
                    raise
                raise ProviderError(NO_KEY_MESSAGE) from exc
            except anthropic.AuthenticationError as exc:
                raise ProviderError("Clé API Anthropic absente ou invalide (ANTHROPIC_API_KEY dans .env).") from exc
            except anthropic.RateLimitError as exc:
                raise ProviderError("Limite de débit de l'API atteinte. Réessaie dans un instant.") from exc
            except anthropic.APIStatusError as exc:
                body = exc.body if isinstance(exc.body, dict) else {}
                detail = (body.get("error") or {}).get("message") or exc.message
                if "credit balance" in detail.lower():
                    detail = ("le compte Anthropic n'a pas de crédit API. Ajoute du crédit sur "
                              "https://platform.claude.com/settings/billing, ou configure un autre "
                              "fournisseur (IMME_PROVIDER dans .env).")
                raise ProviderError(f"Erreur de l'API Anthropic ({exc.status_code}) : {detail}") from exc
            except anthropic.APIConnectionError as exc:
                raise ProviderError("Impossible de joindre l'API Anthropic (réseau).") from exc
            except anthropic.AnthropicError as exc:
                raise ProviderError(f"Client Anthropic : {exc}") from exc

        yield "final", TurnResult(
            content=[_serialize_block(b) for b in response.content],
            tool_uses=[b for b in response.content if b.type == "tool_use"],
            stop=response.stop_reason or "end_turn",
        )


# ------------------------------------------------------------------ format OpenAI

def to_openai_messages(messages: list[dict], system: str) -> list[dict[str, Any]]:
    """Historique pivot → messages /chat/completions."""
    out: list[dict[str, Any]] = [{"role": "system", "content": system}]
    for msg in messages:
        blocks = msg["content"]
        if msg["role"] == "assistant":
            text = "".join(b.get("text", "") for b in blocks if b.get("type") == "text")
            calls = []
            for b in blocks:
                if b.get("type") != "tool_use":
                    continue
                call = {"id": b["id"], "type": "function",
                        "function": {"name": b["name"], "arguments": json.dumps(b["input"], ensure_ascii=False)}}
                if b.get("extra_content"):   # ex. signature de raisonnement exigée par Gemini
                    call["extra_content"] = b["extra_content"]
                calls.append(call)
            entry: dict[str, Any] = {"role": "assistant", "content": text or None}
            if calls:
                entry["tool_calls"] = calls
            if text or calls:
                out.append(entry)
        else:
            for b in blocks:
                if b.get("type") == "tool_result":
                    out.append({"role": "tool", "tool_call_id": b["tool_use_id"], "content": str(b["content"])})
            text = "".join(b.get("text", "") for b in blocks if b.get("type") == "text")
            if text:
                out.append({"role": "user", "content": text})
    return out


def to_openai_tools(tools: list[dict]) -> list[dict[str, Any]]:
    return [{"type": "function",
             "function": {"name": t["name"], "description": t["description"], "parameters": t["input_schema"]}}
            for t in tools]


class OpenAICompatProvider:
    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.settings = settings
        self.transport = transport
        if not settings.openai_base_url:
            raise ProviderError("IMME_OPENAI_BASE_URL n'est pas renseigné dans .env.")

    def _error(self, status: int, body: str) -> ProviderError:
        try:
            data = json.loads(body)
            data = data[0] if isinstance(data, list) and data else data
            detail = (data.get("error") or {}).get("message") or body
        except (ValueError, AttributeError):
            detail = body
        detail = str(detail).strip()[:400]
        if not self.settings.openai_api_key and (status in (400, 401, 403)) and "localhost" not in self.settings.openai_base_url:
            return ProviderError("Aucune clé pour ce fournisseur : colle-la sur la ligne IMME_OPENAI_API_KEY de .env "
                                 "(sans guillemets), puis relance le serveur.")
        if status in (401, 403) or (status == 400 and "authorization" in detail.lower()):
            return ProviderError(f"Clé refusée par le fournisseur ({status}) : vérifie IMME_OPENAI_API_KEY. {detail}")
        if status == 429:
            return ProviderError(f"Quota du fournisseur atteint (429) : attends un peu avant de réessayer. {detail}")
        if status == 404:
            return ProviderError(f"Modèle ou adresse introuvable (404) : vérifie IMME_MODEL et IMME_OPENAI_BASE_URL. {detail}")
        return ProviderError(f"Erreur du fournisseur ({status}) : {detail}")

    async def stream_turn(self, messages: list[dict], system: str, tools: list[dict]
                          ) -> AsyncIterator[tuple[str, Any]]:
        s = self.settings
        payload: dict[str, Any] = {
            "model": s.model,
            "messages": to_openai_messages(messages, system),
            "max_tokens": s.openai_max_tokens,
            "stream": True,
        }
        if tools:
            payload["tools"] = to_openai_tools(tools)
        headers = {"Authorization": f"Bearer {s.openai_api_key}"} if s.openai_api_key else {}
        # En-têtes conseillés par OpenRouter (génériques, aucune donnée personnelle).
        headers |= {"HTTP-Referer": "http://localhost", "X-Title": "imme-AI"}
        url = s.openai_base_url.rstrip("/") + "/chat/completions"

        text_parts: list[str] = []
        calls: dict[int, dict[str, Any]] = {}
        finish = None
        emitted = False   # a-t-on déjà envoyé du texte au navigateur pour ce tour ?

        # Les modèles gratuits laissent parfois tomber le flux AVANT le premier octet (file
        # d'attente). Tant que rien n'a été affiché, on peut relancer proprement.
        for attempt in range(3):
            text_parts.clear(); calls.clear(); finish = None
            try:
                async with httpx.AsyncClient(timeout=httpx.Timeout(300, connect=15),
                                             transport=self.transport) as http:
                    async with http.stream("POST", url, json=payload, headers=headers) as resp:
                        if resp.status_code != 200:
                            raise self._error(resp.status_code, (await resp.aread()).decode("utf-8", "replace"))
                        async for line in resp.aiter_lines():
                            if not line.startswith("data:"):
                                continue
                            data = line[5:].strip()
                            if not data or data == "[DONE]":
                                continue
                            try:
                                chunk = json.loads(data)
                            except ValueError:
                                continue
                            if chunk.get("error"):
                                raise self._error(200, json.dumps(chunk))
                            for choice in chunk.get("choices") or []:
                                delta = choice.get("delta") or {}
                                if delta.get("content"):
                                    text_parts.append(delta["content"])
                                    emitted = True
                                    yield "text", delta["content"]
                                for i, tc in enumerate(delta.get("tool_calls") or []):
                                    slot = calls.setdefault(tc.get("index", i), {"id": "", "name": "", "arguments": ""})
                                    fn = tc.get("function") or {}
                                    slot["id"] = tc.get("id") or slot["id"]
                                    slot["name"] = fn.get("name") or slot["name"]
                                    slot["arguments"] += fn.get("arguments") or ""
                                    if tc.get("extra_content"):
                                        slot["extra_content"] = tc["extra_content"]
                                finish = choice.get("finish_reason") or finish
                break   # flux terminé proprement
            except ProviderError:
                raise   # erreur HTTP applicative (401/404/429…) : pas un simple incident réseau
            except (httpx.ReadError, httpx.ReadTimeout, httpx.RemoteProtocolError,
                    httpx.ConnectError, httpx.ConnectTimeout) as exc:
                if emitted:
                    # Réponse déjà commencée : on ne peut pas la rejouer sans doublon.
                    raise ProviderError("Connexion au fournisseur interrompue en cours de réponse "
                                        "(modèle gratuit surchargé). Renvoie ton message.") from exc
                if attempt == 2:
                    raise ProviderError(
                        f"Le fournisseur n'a pas répondu après 3 tentatives ({type(exc).__name__}). "
                        "Le modèle gratuit est sans doute saturé : réessaie, ou choisis un autre "
                        "modèle dans IMME_MODEL.") from exc
                continue   # rien n'a été affiché : on relance
            except httpx.HTTPError as exc:
                raise ProviderError(f"Impossible de joindre {s.openai_base_url} ({type(exc).__name__}). "
                                    "Le service est-il démarré et l'adresse correcte ?") from exc

        content: list[dict[str, Any]] = []
        text = "".join(text_parts)
        if text:
            content.append({"type": "text", "text": text})
        tool_uses = []
        for _, slot in sorted(calls.items()):
            try:
                args = json.loads(slot["arguments"]) if slot["arguments"].strip() else {}
            except ValueError:
                args = None   # refusé plus loin par la validation d'entrée, jamais exécuté
            block = {"type": "tool_use", "id": slot["id"] or f"call_{uuid.uuid4().hex[:16]}",
                     "name": slot["name"], "input": args}
            if slot.get("extra_content"):
                block["extra_content"] = slot["extra_content"]
            content.append(block)
            tool_uses.append(SimpleNamespace(type="tool_use", id=block["id"], name=block["name"], input=args))

        stop = {"length": "max_tokens", "content_filter": "refusal"}.get(finish or "", "end_turn")
        if tool_uses and stop == "end_turn":
            stop = "tool_use"
        yield "final", TurnResult(content=content, tool_uses=tool_uses, stop=stop)


def make_provider(settings: Settings, client: Any | None = None) -> Any:
    if client is not None or settings.provider == "anthropic":
        return AnthropicProvider(settings, client)
    if settings.provider == "openai_compat":
        return OpenAICompatProvider(settings)
    raise ProviderError(f"IMME_PROVIDER inconnu : {settings.provider} (attendu : anthropic ou openai_compat).")
