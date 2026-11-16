"""INCIDENT-RESPONSE (squelette) : playbooks guidés confinement → éradication → récupération → post-mortem.

À étendre : ajouter des types d'incident dans PLAYBOOKS, puis des tools de suivi
(chronologie de l'incident, checklist persistée en base, génération du post-mortem).
"""
from __future__ import annotations

from typing import Any

from ..base import Skill, Tool, ToolContext

PHASES = ["confinement", "eradication", "recuperation", "post_mortem"]

PLAYBOOKS: dict[str, dict[str, list[str]]] = {
    "compte_compromis": {
        "confinement": ["Révoquer toutes les sessions et jetons du compte", "Réinitialiser le mot de passe depuis un poste sain",
                        "Activer ou réenrôler la MFA", "Préserver les logs d'authentification avant rotation"],
        "eradication": ["Supprimer règles de transfert mail, clés SSH, jetons d'API et applications OAuth ajoutés",
                        "Chercher la réutilisation du mot de passe sur d'autres services"],
        "recuperation": ["Rendre l'accès à l'utilisateur", "Surveillance renforcée du compte pendant 30 jours"],
        "post_mortem": ["Vecteur d'entrée (phishing, fuite, force brute) ?", "Quelle détection aurait dû sonner plus tôt ?"],
    },
    "ransomware": {
        "confinement": ["Isoler du réseau les machines touchées SANS les éteindre (mémoire = preuves)",
                        "Couper les partages et les comptes d'administration utilisés", "Mettre les sauvegardes hors d'atteinte"],
        "eradication": ["Identifier la souche et le point d'entrée", "Réinitialiser tous les secrets du domaine",
                        "Reconstruire les machines compromises plutôt que les nettoyer"],
        "recuperation": ["Restaurer depuis une sauvegarde vérifiée saine, par ordre de criticité",
                         "Vérifier l'absence de persistance avant reconnexion au réseau"],
        "post_mortem": ["Délai entre l'accès initial et le chiffrement ?", "Les sauvegardes étaient-elles réellement isolées et testées ?",
                        "Obligations de notification (CNIL sous 72 h si données personnelles)"],
    },
    "serveur_web_compromis": {
        "confinement": ["Retirer le serveur du répartiteur ou filtrer son trafic", "Capturer mémoire et disque avant toute modification",
                        "Bloquer les IOC connus sur le pare-feu"],
        "eradication": ["Localiser webshells et fichiers modifiés (comparaison avec le dépôt)", "Corriger la faille exploitée",
                        "Faire tourner tous les secrets présents sur le serveur"],
        "recuperation": ["Redéployer depuis une image saine", "Surveiller les logs d'accès sur les chemins attaqués"],
        "post_mortem": ["Faille connue non corrigée ? Depuis quand ?", "Quelles données ont pu sortir ?"],
    },
}


def ir_playbook(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    kind = args["incident_type"]
    if kind not in PLAYBOOKS:
        return {"error": "Type inconnu.", "available": sorted(PLAYBOOKS)}
    return {"incident_type": kind, "phases": {phase: PLAYBOOKS[kind][phase] for phase in PHASES}}


SKILL = Skill(
    name="incident_response",
    title="INCIDENT-RESPONSE",
    description="Playbooks de réponse à incident : confinement, éradication, récupération, post-mortem.",
    status="skeleton",
    system_prompt="""\
En situation d'incident, commence par deux questions : qu'est-ce qui est observé, et qu'est-ce qui
est encore en cours ? Puis déroule les phases dans l'ordre (confinement avant tout), une action à
la fois, en rappelant de préserver les preuves avant de modifier quoi que ce soit.
ir_playbook fournit une trame pour les cas courants ; adapte-la au contexte décrit.""",
    tools=[
        Tool(
            name="ir_playbook",
            description="Trame de playbook pour un type d'incident courant, phase par phase.",
            input_schema={
                "type": "object",
                "properties": {"incident_type": {"type": "string", "enum": sorted(PLAYBOOKS)}},
                "required": ["incident_type"],
            },
            handler=ir_playbook,
        ),
    ],
)
