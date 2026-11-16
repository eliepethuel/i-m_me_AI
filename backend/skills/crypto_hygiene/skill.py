"""CRYPTO-HYGIENE (squelette) : chiffrement, gestion de secrets, hachage de mots de passe.

À étendre : analyse d'une config TLS complète, vérification de paramètres dans du code,
générateur de politique de rotation des secrets.
"""
from __future__ import annotations

from typing import Any

from ..base import Skill, Tool, ToolContext

RECOMMENDATIONS: dict[str, dict[str, Any]] = {
    "password_hashing": {
        "use": ["Argon2id (m=19 Mio, t=2, p=1 au minimum — recommandations OWASP)", "scrypt (N=2^17, r=8, p=1)",
                "bcrypt (coût ≥ 10) si rien d'autre n'est disponible"],
        "avoid": ["MD5, SHA-1, SHA-256 simples ou salés : trop rapides", "Chiffrement réversible des mots de passe"],
        "notes": ["Sel aléatoire unique par mot de passe (géré par ces algorithmes)", "Re-hacher à la connexion quand les paramètres évoluent"],
    },
    "symmetric_encryption": {
        "use": ["AES-256-GCM", "ChaCha20-Poly1305"],
        "avoid": ["Mode ECB", "CBC sans authentification", "DES, 3DES, RC4"],
        "notes": ["Nonce unique par message et par clé", "Toujours du chiffrement authentifié (AEAD)"],
    },
    "asymmetric": {
        "use": ["Ed25519 (signature), X25519 (échange de clé)", "RSA ≥ 3072 bits avec OAEP / PSS si compatibilité requise"],
        "avoid": ["RSA 1024, PKCS#1 v1.5 pour du neuf", "DSA"],
        "notes": ["Surveiller la migration post-quantique (ML-KEM, ML-DSA)"],
    },
    "tls": {
        "use": ["TLS 1.3, TLS 1.2 avec suites ECDHE + AEAD", "HSTS, certificats renouvelés automatiquement (ACME)"],
        "avoid": ["SSLv3, TLS 1.0 / 1.1", "Désactiver la vérification des certificats"],
        "notes": [],
    },
    "secrets_management": {
        "use": ["Coffre de secrets (Vault, gestionnaire du fournisseur cloud) ou variables d'environnement injectées au déploiement",
                "Rotation régulière et immédiate après toute exposition", "Détection de secrets en pré-commit (gitleaks)"],
        "avoid": ["Secrets dans le code, dans git, dans les images de conteneur ou les logs"],
        "notes": ["Un secret poussé dans un dépôt est compromis même après suppression : le révoquer"],
    },
    "random": {
        "use": ["Générateur du système : secrets (Python), crypto.randomBytes (Node), /dev/urandom"],
        "avoid": ["random, Math.random, rand() pour tout ce qui est jeton, clé ou mot de passe"],
        "notes": [],
    },
}


def crypto_recommendation(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    return {"topic": args["topic"], **RECOMMENDATIONS[args["topic"]]}


SKILL = Skill(
    name="crypto_hygiene",
    title="CRYPTO-HYGIENE",
    description="Bonnes pratiques de chiffrement, de gestion de secrets et de hachage de mots de passe.",
    status="skeleton",
    system_prompt="""\
Règle de base : ne jamais inventer sa propre cryptographie, utiliser les primitives de haut niveau
d'une bibliothèque reconnue. Appelle crypto_recommendation pour donner des paramètres précis plutôt
que de les citer de mémoire, puis adapte au langage et au contexte de l'utilisateur avec un exemple
de code utilisant une bibliothèque standard.""",
    tools=[
        Tool(
            name="crypto_recommendation",
            description="Recommandations à jour (à utiliser / à éviter / paramètres) pour un domaine cryptographique.",
            input_schema={
                "type": "object",
                "properties": {"topic": {"type": "string", "enum": sorted(RECOMMENDATIONS)}},
                "required": ["topic"],
            },
            handler=crypto_recommendation,
        ),
    ],
)
