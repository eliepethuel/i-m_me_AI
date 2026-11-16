"""WEB : donner à l'agent des yeux et des mains sur le web public.

- web_fetch : LECTURE passive d'une page publique (titre, texte, formulaires, liens). Ne demande
  aucune validation, mais est protégé contre le SSRF : refuse toute cible qui se résout vers une
  adresse interne (loopback, réseau privé, lien-local, métadonnées cloud).
- web_submit : action SORTANTE (remplir et soumettre un formulaire — p. ex. créer un compte). Elle
  n'est JAMAIS exécutée par le modèle : requires_confirmation=True la met en file d'attente ; elle
  n'est lancée qu'après validation explicite de l'utilisateur dans le panneau ACTIONS (voir
  backend/agent/loop.py et l'endpoint /api/actions). Les champs secrets restent à la charge de
  l'utilisateur ; le modèle ne doit pas les pré-remplir.

Volontairement sans dépendance de parsing HTML : extraction déterministe par motifs (imparfaite,
suffisante pour qu'un agent lise une page et repère un formulaire). Les CAPTCHA et les étapes
anti-robot ne sont pas contournés : si une page en exige un, l'agent le signale à l'utilisateur.
"""
from __future__ import annotations

import html as html_mod
import ipaddress
import re
import socket
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from ...config import get_settings
from ..base import Skill, Tool, ToolContext

# Transport httpx injectable par les tests (httpx.MockTransport) ; None en production.
TEST_TRANSPORT: httpx.AsyncBaseTransport | None = None

_SCRIPT_STYLE = re.compile(r"<(script|style)\b[^>]*>.*?</\1>", re.I | re.S)
_TAG = re.compile(r"<[^>]+>")
_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_FORM = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
_FIELD = re.compile(r"<(input|select|textarea)\b([^>]*)>", re.I)
_ATTR = re.compile(r'([a-zA-Z0-9_-]+)\s*=\s*"([^"]*)"')
_LINK = re.compile(r'<a\b[^>]*\bhref\s*=\s*"([^"]+)"[^>]*>(.*?)</a>', re.I | re.S)


def _attrs(raw: str) -> dict[str, str]:
    return {k.lower(): html_mod.unescape(v) for k, v in _ATTR.findall(raw)}


def parse_html(body: str, base_url: str = "") -> dict[str, Any]:
    """Page HTML → titre, texte lisible, formulaires et liens. Fonction pure (testable)."""
    title_match = _TITLE.search(body)
    title = re.sub(r"\s+", " ", html_mod.unescape(title_match.group(1)).strip()) if title_match else ""

    forms = []
    for attrs_raw, inner in _FORM.findall(body):
        fa = _attrs(attrs_raw)
        fields = []
        for tag, field_raw in _FIELD.findall(inner):
            at = _attrs(field_raw)
            name = at.get("name")
            if not name:
                continue
            fields.append({"name": name, "type": at.get("type", tag.lower()),
                           "required": "required" in field_raw.lower(),
                           **({"value": at["value"]} if at.get("value") else {})})
        forms.append({
            "action": urljoin(base_url, fa["action"]) if fa.get("action") else base_url,
            "method": (fa.get("method") or "get").upper(),
            "fields": fields,
        })

    links = []
    for href, text in _LINK.findall(body):
        label = re.sub(r"\s+", " ", _TAG.sub("", html_mod.unescape(text)).strip())
        url = urljoin(base_url, html_mod.unescape(href))
        if url.startswith(("http://", "https://")):
            links.append({"text": label[:80], "url": url})

    text = _TAG.sub(" ", _SCRIPT_STYLE.sub(" ", body))
    text = re.sub(r"[ \t]+", " ", re.sub(r"\n\s*\n+", "\n\n", html_mod.unescape(text))).strip()
    return {"title": title, "text": text, "forms": forms, "links": links[:50]}


def _check_public_host(url: str) -> tuple[str, str | None]:
    """Valide le schéma et refuse toute cible non publique (anti-SSRF). Renvoie (host, erreur)."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        return "", "URL invalide : schéma http(s) attendu."
    host = parts.hostname
    if not host:
        return "", "URL invalide : hôte absent."
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return host, f"Résolution DNS impossible pour {host}."
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            continue
        if not ip.is_global or ip.is_multicast:
            return host, (f"Refusé : {host} se résout vers une adresse non publique ({ip}). "
                          "Pour auditer un hôte interne, déclare-le dans CIBLES et utilise les tools d'audit.")
    return host, None


def _client(settings: Any) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=httpx.Timeout(settings.web_timeout, connect=10),
        follow_redirects=False,
        transport=TEST_TRANSPORT,
        headers={"User-Agent": "imme-AI-agent", "Accept-Language": "fr,en;q=0.8"},
    )


async def web_fetch(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    url = args["url"].strip()
    host, err = _check_public_host(url)
    if err:
        return {"error": err}
    settings = get_settings()
    try:
        async with _client(settings) as http:
            resp = await http.get(url)
    except httpx.HTTPError as exc:
        return {"error": f"Requête impossible : {type(exc).__name__}"}

    if resp.is_redirect:
        return {"url": url, "status": resp.status_code,
                "redirect_to": resp.headers.get("location"),
                "note": "Redirection : rappelle web_fetch sur l'URL de destination pour la suivre."}

    raw = resp.content[: settings.web_max_bytes]
    ctype = resp.headers.get("content-type", "")
    if "html" not in ctype and "xml" not in ctype and not ctype.startswith("text/"):
        return {"url": url, "status": resp.status_code, "content_type": ctype,
                "note": "Contenu non textuel : non extrait."}

    body = raw.decode(resp.encoding or "utf-8", "replace")
    parsed = parse_html(body, str(resp.url)) if "html" in ctype or "xml" in ctype else {
        "title": "", "text": body, "forms": [], "links": []}
    parsed["text"] = parsed["text"][:20_000]
    return {"url": str(resp.url), "status": resp.status_code, "content_type": ctype, **parsed,
            "limits": "Extraction par motifs : le contenu chargé en JavaScript n'est pas vu."}


async def web_submit(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    """Exécuté UNIQUEMENT après validation de l'utilisateur (porte requires_confirmation)."""
    url = args["url"].strip()
    host, err = _check_public_host(url)   # revalidation au moment de l'exécution
    if err:
        return {"error": err}
    method = (args.get("method") or "POST").upper()
    if method not in ("POST", "GET"):
        return {"error": "Méthode non autorisée (POST ou GET)."}
    fields = args.get("fields") or {}
    if not isinstance(fields, dict):
        return {"error": "« fields » doit être un objet nom → valeur."}
    data = {str(k): str(v) for k, v in fields.items()}
    settings = get_settings()
    try:
        async with _client(settings) as http:
            if method == "GET":
                resp = await http.get(url, params=data)
            elif args.get("as_json"):
                resp = await http.post(url, json=fields)
            else:
                resp = await http.post(url, data=data)
    except httpx.HTTPError as exc:
        return {"error": f"Soumission impossible : {type(exc).__name__}"}
    text = parse_html(resp.text, str(resp.url))["text"][:4_000] if "html" in resp.headers.get(
        "content-type", "") else resp.text[:4_000]
    return {"submitted": True, "url": str(resp.url), "status": resp.status_code,
            "redirect_to": resp.headers.get("location"), "response_excerpt": text}


SKILL = Skill(
    name="web",
    title="WEB",
    description="Lecture de pages web publiques, et soumission de formulaires / inscriptions soumise à ta validation.",
    system_prompt="""\
web_fetch lit une page publique (titre, texte, formulaires détectés avec le nom de leurs champs,
liens). Sers-t'en pour te documenter, vérifier une info à jour, ou repérer le formulaire d'une page
d'inscription avant de la remplir. Il refuse les adresses internes (anti-SSRF) : pour auditer un
hôte interne, passe par CIBLES et les tools d'audit.
web_submit remplit et envoie un formulaire (créer un compte, s'inscrire). C'est une action SORTANTE :
elle n'est pas exécutée tout de suite, elle est mise en file et l'utilisateur la valide dans le
panneau ACTIONS. Déroule donc : (1) web_fetch sur la page pour lire les champs réels du formulaire,
(2) construis l'entrée de web_submit avec l'action, la méthode et les champs lus, (3) appelle
web_submit, (4) explique à l'utilisateur ce qui sera envoyé et attends sa validation.
Ne mets jamais dans « fields » un mot de passe, un code reçu par SMS/e-mail ou un numéro de carte :
laisse l'utilisateur les saisir lui-même. Si la page exige un CAPTCHA ou une étape anti-robot, ne
tente pas de la contourner : signale-le et laisse l'utilisateur finir.""",
    tools=[
        Tool(
            name="web_fetch",
            description="Lit une page web PUBLIQUE et renvoie titre, texte, formulaires (avec le nom des champs) et liens. "
                        "Lecture seule, sans validation. Refuse les adresses internes (anti-SSRF).",
            input_schema={
                "type": "object",
                "properties": {"url": {"type": "string", "description": "URL http(s) de la page à lire."}},
                "required": ["url"],
            },
            handler=web_fetch,
            sensitive=True,
        ),
        Tool(
            name="web_submit",
            description="ACTION SORTANTE — remplit et soumet un formulaire web (p. ex. inscription). Mise en file et "
                        "exécutée seulement après validation de l'utilisateur. Ne jamais y mettre de secret en clair.",
            input_schema={
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "URL d'action du formulaire (attribut action)."},
                    "method": {"type": "string", "enum": ["POST", "GET"], "description": "Méthode d'envoi (défaut POST)."},
                    "fields": {"type": "object", "description": "Champs à envoyer, nom → valeur (sans secret en clair)."},
                    "as_json": {"type": "boolean", "description": "Envoyer en JSON plutôt qu'en formulaire (défaut false)."},
                },
                "required": ["url", "fields"],
            },
            handler=web_submit,
            sensitive=True,
            requires_confirmation=True,
        ),
    ],
)
