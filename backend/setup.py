"""Assistant de configuration : python -m backend.setup

Demande le mot de passe et la clé maître (saisie masquée), écrit leurs hachages scrypt
dans .env. Les secrets en clair ne sont jamais stockés.
"""
from __future__ import annotations

import getpass
import re
import shutil

from .auth import hash_secret
from .config import ROOT

ENV, EXAMPLE = ROOT / ".env", ROOT / ".env.example"


def _ask(label: str, recommended: int) -> str:
    """Longueur recommandée, non imposée : en dessous, on avertit et on demande confirmation."""
    while True:
        first = getpass.getpass(f"{label} ({recommended} caractères ou plus recommandés) : ")
        if not first:
            print("  Vide : saisis une valeur.")
            continue
        if len(first) < recommended:
            answer = input(f"  ⚠ Seulement {len(first)} caractères : facile à deviner. Garder quand même ? [o/N] ")
            if answer.strip().lower() not in ("o", "oui", "y", "yes"):
                continue
        if first != getpass.getpass("  Confirmer : "):
            print("  Les deux saisies diffèrent.")
            continue
        return first


def _set(text: str, key: str, value: str) -> str:
    line = f"{key}={value}"
    if re.search(rf"^{key}=.*$", text, flags=re.M):
        return re.sub(rf"^{key}=.*$", lambda _: line, text, flags=re.M)
    return text.rstrip("\n") + "\n" + line + "\n"


def main() -> None:
    if not ENV.exists():
        shutil.copy(EXAMPLE, ENV)
        print("Fichier .env créé à partir de .env.example")
    text = ENV.read_text(encoding="utf-8")
    username = input("Identifiant [admin] : ").strip() or "admin"
    text = _set(text, "IMME_ADMIN_USERNAME", username)
    text = _set(text, "IMME_ADMIN_PASSWORD_HASH", hash_secret(_ask("Mot de passe", 10)))
    text = _set(text, "IMME_MASTER_KEY_HASH", hash_secret(_ask("Clé maître", 16)))
    ENV.write_text(text, encoding="utf-8")
    print("Hachages écrits dans .env. Pense à renseigner ANTHROPIC_API_KEY dans ce même fichier.")


if __name__ == "__main__":
    main()
