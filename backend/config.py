"""Configuration : tout vient du fichier .env (jamais de secret dans le code)."""
from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

# Une variable vide (« ANTHROPIC_API_KEY= » dans .env) masquerait le profil créé par
# « ant auth login » : le SDK la prendrait pour une clé vide. On la retire.
for _name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"):
    if os.environ.get(_name, None) is not None and not os.environ[_name].strip():
        del os.environ[_name]


def _bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Settings:
    anthropic_api_key: str
    model: str
    effort: str
    enable_fallbacks: bool
    max_tokens: int
    max_tool_iterations: int
    admin_username: str
    admin_password_hash: str
    master_key_hash: str
    db_path: Path
    session_ttl_hours: int
    cookie_secure: bool
    nvd_api_key: str
    provider: str
    openai_base_url: str
    openai_api_key: str
    openai_max_tokens: int
    memory_context_limit: int
    web_timeout: int
    web_max_bytes: int
    search_provider: str
    search_url: str
    search_max_results: int
    tor_proxy: str

    @property
    def auth_configured(self) -> bool:
        return bool(self.admin_password_hash and self.master_key_hash)


@lru_cache
def get_settings() -> Settings:
    db_path = Path(os.getenv("IMME_DB_PATH", "data/imme.db"))
    if not db_path.is_absolute():
        db_path = ROOT / db_path
    return Settings(
        anthropic_api_key=os.getenv("ANTHROPIC_API_KEY", "").strip(),
        model=os.getenv("IMME_MODEL", "claude-opus-5-5").strip(),
        effort=os.getenv("IMME_EFFORT", "high").strip(),
        enable_fallbacks=_bool("IMME_ENABLE_FALLBACKS", True),
        max_tokens=int(os.getenv("IMME_MAX_TOKENS", "16000")),
        # Plus d'étapes = plus d'autonomie : l'agent peut enchaîner plan → tools → synthèse
        # sur une tâche composée sans rendre la main à chaque étape.
        max_tool_iterations=int(os.getenv("IMME_MAX_TOOL_ITERATIONS", "20")),
        admin_username=os.getenv("IMME_ADMIN_USERNAME", "admin").strip(),
        admin_password_hash=os.getenv("IMME_ADMIN_PASSWORD_HASH", "").strip(),
        master_key_hash=os.getenv("IMME_MASTER_KEY_HASH", "").strip(),
        db_path=db_path,
        session_ttl_hours=int(os.getenv("IMME_SESSION_TTL_HOURS", "12")),
        cookie_secure=_bool("IMME_COOKIE_SECURE", False),
        nvd_api_key=os.getenv("NVD_API_KEY", "").strip(),
        provider=os.getenv("IMME_PROVIDER", "anthropic").strip().lower(),
        openai_base_url=os.getenv("IMME_OPENAI_BASE_URL", "").strip(),
        openai_api_key=os.getenv("IMME_OPENAI_API_KEY", "").strip(),
        openai_max_tokens=int(os.getenv("IMME_OPENAI_MAX_TOKENS", "4096")),
        # Mémoire persistante : combien de souvenirs récents injectés dans le prompt système.
        memory_context_limit=int(os.getenv("IMME_MEMORY_CONTEXT", "24")),
        # Accès web : délai et taille max d'une page lue (anti-DoS sur l'agent lui-même).
        web_timeout=int(os.getenv("IMME_WEB_TIMEOUT", "15")),
        web_max_bytes=int(os.getenv("IMME_WEB_MAX_BYTES", "2000000")),
        # Recherche web : "duckduckgo" (sans clé, par défaut) ou "searxng" (+ IMME_SEARCH_URL).
        search_provider=os.getenv("IMME_SEARCH_PROVIDER", "duckduckgo").strip().lower(),
        search_url=os.getenv("IMME_SEARCH_URL", "").strip(),
        search_max_results=int(os.getenv("IMME_SEARCH_MAX_RESULTS", "8")),
        # Dark web : proxy SOCKS d'un démon Tor que l'utilisateur fait tourner lui-même
        # (ex. socks5h://127.0.0.1:9050). Vide = accès .onion désactivé.
        tor_proxy=os.getenv("IMME_TOR_PROXY", "").strip(),
    )
