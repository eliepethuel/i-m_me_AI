"""REPORT (squelette) : génère un rapport de sécurité en Markdown et l'exporte en fichier.

À étendre : export PDF/HTML, modèles de rapport (audit, incident, pentest interne),
agrégation automatique des findings de la conversation.
"""
from __future__ import annotations

import re
import time
import unicodedata
from typing import Any

from ...config import ROOT
from ..base import Skill, Tool, ToolContext

REPORTS_DIR = ROOT / "data" / "reports"
MAX_REPORT_CHARS = 500_000


def _slug(title: str) -> str:
    ascii_title = unicodedata.normalize("NFKD", title).encode("ascii", "ignore").decode()
    return re.sub(r"[^a-z0-9]+", "-", ascii_title.lower()).strip("-")[:50] or "rapport"


def export_report(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    markdown = args["markdown"]
    if len(markdown) > MAX_REPORT_CHARS:
        return {"error": "Rapport trop volumineux."}
    name = f"{time.strftime('%Y%m%d-%H%M%S')}-{_slug(args['title'])}.md"   # nom dérivé, jamais fourni tel quel
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    (REPORTS_DIR / name).write_text(markdown, encoding="utf-8", newline="\n")
    return {"saved": True, "filename": name, "download_url": f"/api/reports/{name}"}


SKILL = Skill(
    name="report",
    title="REPORT",
    description="Rapport de sécurité en Markdown, exportable en fichier.",
    status="skeleton",
    system_prompt="""\
Quand l'utilisateur demande un rapport, rédige-le en Markdown avec ce plan : résumé exécutif
(5 lignes, sans jargon), périmètre et méthode, constats classés par gravité (description, preuve,
impact, recommandation), plan d'action priorisé, limites de l'analyse. N'y mets que des constats
issus de la conversation ; ne recopie aucun secret en clair.
Appelle ensuite export_report et donne le lien de téléchargement renvoyé sous forme de lien Markdown.""",
    tools=[
        Tool(
            name="export_report",
            description="Enregistre un rapport Markdown sur le serveur et renvoie son lien de téléchargement.",
            input_schema={
                "type": "object",
                "properties": {
                    "title": {"type": "string", "description": "Titre court du rapport."},
                    "markdown": {"type": "string", "description": "Contenu complet du rapport en Markdown."},
                },
                "required": ["title", "markdown"],
            },
            handler=export_report,
            sensitive=True,
        ),
    ],
)
