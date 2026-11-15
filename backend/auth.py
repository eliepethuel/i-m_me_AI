"""Authentification : identifiant + mot de passe + clé maître, session par cookie HttpOnly."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from collections import defaultdict

from fastapi import HTTPException, Request

from . import db
from .config import get_settings

COOKIE_NAME = "imme_session"
_N, _R, _P = 2**14, 8, 1


def hash_secret(secret: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(secret.encode(), salt=salt, n=_N, r=_R, p=_P, dklen=32)
    return f"scrypt${_N}${_R}${_P}${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"


def verify_secret(secret: str, stored: str) -> bool:
    try:
        _, n, r, p, salt_b64, digest_b64 = stored.split("$")
        salt, expected = base64.b64decode(salt_b64), base64.b64decode(digest_b64)
        digest = hashlib.scrypt(secret.encode(), salt=salt, n=int(n), r=int(r), p=int(p),
                                dklen=len(expected))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest, expected)


class LoginThrottle:
    """Anti-bruteforce en mémoire : 5 échecs → blocage 5 minutes par adresse IP."""

    MAX_FAILURES, WINDOW = 5, 300

    def __init__(self) -> None:
        self._failures: dict[str, list[float]] = defaultdict(list)

    def blocked(self, ip: str) -> bool:
        now = time.time()
        self._failures[ip] = [t for t in self._failures[ip] if now - t < self.WINDOW]
        return len(self._failures[ip]) >= self.MAX_FAILURES

    def fail(self, ip: str) -> None:
        self._failures[ip].append(time.time())

    def reset(self, ip: str) -> None:
        self._failures.pop(ip, None)


throttle = LoginThrottle()


def check_credentials(username: str, password: str, master_key: str) -> bool:
    s = get_settings()
    if not s.auth_configured:
        return False  # échec fermé : pas de hachage configuré, pas d'accès
    # Les trois vérifications sont toujours exécutées (pas de court-circuit temporel).
    ok_user = hmac.compare_digest(username.encode(), s.admin_username.encode())
    ok_pass = verify_secret(password, s.admin_password_hash)
    ok_key = verify_secret(master_key, s.master_key_hash)
    return ok_user and ok_pass and ok_key


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(username: str) -> str:
    token = secrets.token_urlsafe(32)
    now = time.time()
    with db.connect() as conn:
        conn.execute("DELETE FROM auth_sessions WHERE expires_at < ?", (now,))
        conn.execute(
            "INSERT INTO auth_sessions (token_hash, username, created_at, expires_at) VALUES (?, ?, ?, ?)",
            (_token_hash(token), username, now, now + get_settings().session_ttl_hours * 3600),
        )
    return token


def session_user(token: str | None) -> str | None:
    if not token:
        return None
    with db.connect() as conn:
        row = conn.execute(
            "SELECT username FROM auth_sessions WHERE token_hash = ? AND expires_at > ?",
            (_token_hash(token), time.time()),
        ).fetchone()
    return row["username"] if row else None


def destroy_session(token: str | None) -> None:
    if token:
        with db.connect() as conn:
            conn.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (_token_hash(token),))


def require_user(request: Request) -> str:
    """Dépendance FastAPI : toute route /api (hors login) passe par ici."""
    user = session_user(request.cookies.get(COOKIE_NAME))
    if not user:
        raise HTTPException(status_code=401, detail="Authentification requise")
    return user
