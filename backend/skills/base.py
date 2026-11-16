"""Briques de base des skills + registre à chargement dynamique.

Ajouter un skill = créer backend/skills/<nom>/skill.py qui expose une variable SKILL.
Le registre le découvre au démarrage, sans modification du cœur.
"""
from __future__ import annotations

import importlib
import logging
import pkgutil
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

log = logging.getLogger("imme.skills")


@dataclass
class ToolContext:
    """Contexte passé à chaque tool (qui appelle, dans quelle conversation)."""
    actor: str
    conversation_id: str


Handler = Callable[[dict[str, Any], ToolContext], Any | Awaitable[Any]]


@dataclass
class Tool:
    name: str
    description: str
    input_schema: dict[str, Any]
    handler: Handler
    # sensitive : l'appel est journalisé dans l'audit (toujours vrai pour un tool actif).
    sensitive: bool = False
    # requires_authorized_target : tool ACTIF (touche le réseau d'une cible). Le garde-fou
    # refuse l'appel tant que l'utilisateur n'a pas déclaré la cible via l'interface.
    requires_authorized_target: bool = False
    target_param: str | None = None
    # requires_confirmation : action SORTANTE/irréversible (inscription, envoi, soumission de
    # formulaire). Le tool n'est jamais exécuté directement par le modèle : il est mis en file
    # d'attente et n'est lancé qu'après validation explicite de l'utilisateur (panneau ACTIONS).
    requires_confirmation: bool = False

    def api_definition(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": self.input_schema,
            "eager_input_streaming": True,
        }


@dataclass
class Skill:
    name: str            # identifiant technique, ex. "threat_intel"
    title: str           # nom affiché, ex. "THREAT-INTEL"
    description: str
    system_prompt: str   # expertise injectée dans le prompt système
    tools: list[Tool] = field(default_factory=list)
    status: str = "ready"  # "ready" | "skeleton"


_TYPES = {"string": str, "integer": int, "number": (int, float), "boolean": bool,
          "object": dict, "array": list}


def validate_input(schema: dict[str, Any], args: Any) -> str | None:
    """Validation minimale d'une entrée de tool contre son schéma. Renvoie l'erreur ou None.

    Nécessaire car les entrées sont streamées (eager_input_streaming) : le serveur ne les
    valide plus et une entrée tronquée peut se parser comme un objet partiel valide.
    """
    if not isinstance(args, dict):
        return "l'entrée doit être un objet JSON"
    props = schema.get("properties", {})
    for key in schema.get("required", []):
        if key not in args:
            return f"champ requis manquant : {key}"
    for key, value in args.items():
        spec = props.get(key)
        if spec is None:
            return f"champ inconnu : {key}"
        expected = _TYPES.get(spec.get("type", ""))
        if expected and (not isinstance(value, expected) or
                         (spec["type"] in ("integer", "number") and isinstance(value, bool))):
            return f"type invalide pour {key} (attendu : {spec['type']})"
        if "enum" in spec and value not in spec["enum"]:
            return f"valeur invalide pour {key} (attendu : {', '.join(map(str, spec['enum']))})"
    return None


class Registry:
    def __init__(self) -> None:
        self.skills: dict[str, Skill] = {}
        self._tools: dict[str, tuple[Skill, Tool]] = {}

    def register(self, skill: Skill) -> None:
        for tool in skill.tools:
            if tool.name in self._tools:
                raise ValueError(f"Tool en double : {tool.name}")
            if tool.requires_authorized_target and not tool.target_param:
                raise ValueError(f"Tool actif sans target_param : {tool.name}")
            self._tools[tool.name] = (skill, tool)
        self.skills[skill.name] = skill

    def load_all(self) -> "Registry":
        from .. import skills as pkg
        for info in sorted(pkgutil.iter_modules(pkg.__path__), key=lambda i: i.name):
            if not info.ispkg:
                continue
            try:
                module = importlib.import_module(f"{pkg.__name__}.{info.name}.skill")
                self.register(module.SKILL)
            except Exception:  # un skill cassé ne doit pas empêcher l'agent de démarrer
                log.exception("Échec du chargement du skill %s", info.name)
        return self

    def find_tool(self, name: str) -> tuple[Skill, Tool] | None:
        return self._tools.get(name)

    def api_tools(self) -> list[dict[str, Any]]:
        return [tool.api_definition() for _, tool in self._tools.values()]

    def describe(self) -> list[dict[str, Any]]:
        return [
            {"name": s.name, "title": s.title, "description": s.description, "status": s.status,
             "tools": [{"name": t.name, "active": t.requires_authorized_target,
                        "confirm": t.requires_confirmation} for t in s.tools]}
            for s in self.skills.values()
        ]


_registry: Registry | None = None


def get_registry() -> Registry:
    global _registry
    if _registry is None:
        _registry = Registry().load_all()
    return _registry
