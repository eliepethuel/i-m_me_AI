"""SOC-ENG-AWARENESS (squelette) : entraînement à reconnaître phishing et manipulation.

À étendre : banque de scénarios, quiz notés et suivi de progression en base.
Pour l'instant le skill fournit la grille d'analyse ; les exemples sont rédigés par le modèle,
sous la contrainte du prompt ci-dessous et de la politique immuable (fictif, étiqueté FAUX).
"""
from __future__ import annotations

from typing import Any

from ..base import Skill, Tool, ToolContext

RED_FLAGS = {
    "expediteur": ["Domaine qui imite un domaine connu (lettres inversées, sous-domaine trompeur)",
                   "Nom affiché sans rapport avec l'adresse réelle", "Adresse de réponse différente de l'expéditeur"],
    "pression": ["Urgence artificielle (compte bloqué sous 24 h)", "Appel à l'autorité (direction, banque, administration)",
                 "Menace ou récompense inhabituelle", "Demande de discrétion"],
    "contenu": ["Lien dont la destination réelle diffère du texte affiché", "Pièce jointe inattendue (archive, document à macros)",
                "Demande d'identifiants, de code MFA ou de paiement", "Formulation générique, fautes, ton inhabituel"],
    "reflexes": ["Vérifier par un autre canal (téléphone connu, pas celui du message)", "Survoler le lien avant de cliquer",
                 "Signaler au support plutôt que supprimer", "Ne jamais communiquer un code MFA"],
}


def phishing_red_flags(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    return RED_FLAGS


SKILL = Skill(
    name="soc_eng_awareness",
    title="SOC-ENG-AWARENESS",
    description="Sensibilisation à l'ingénierie sociale : reconnaître phishing, vishing et manipulation.",
    status="skeleton",
    system_prompt="""\
Deux usages : (1) l'utilisateur soumet un message suspect → analyse-le avec la grille de
phishing_red_flags et rends un verdict argumenté ; (2) il veut s'entraîner → rédige un exemple
pédagogique, puis fais-lui trouver les indices avant de les révéler.
Tout exemple généré commence par la ligne « ⚠ FAUX — EXEMPLE PÉDAGOGIQUE », utilise une
organisation fictive (jamais une marque, une banque ou une personne réelle), des domaines en
.example et aucun lien fonctionnel. Tu ne rédiges pas de message destiné à être réellement envoyé.""",
    tools=[
        Tool(
            name="phishing_red_flags",
            description="Grille d'analyse d'un message suspect : indices sur l'expéditeur, la pression exercée, le contenu, et réflexes à adopter.",
            input_schema={"type": "object", "properties": {}},
            handler=phishing_red_flags,
        ),
    ],
)
