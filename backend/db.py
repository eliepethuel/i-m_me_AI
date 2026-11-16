"""Persistance SQLite : sessions d'auth, conversations, messages, audit, cibles autorisées."""
from __future__ import annotations

import json
import sqlite3
import time
import uuid
from contextlib import contextmanager
from typing import Any, Iterator

from .config import get_settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS auth_sessions (
    token_hash TEXT PRIMARY KEY,
    username   TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS conversations (
    id         TEXT PRIMARY KEY,
    title      TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    role            TEXT NOT NULL,
    content         TEXT NOT NULL,          -- blocs de contenu au format API (JSON)
    created_at      REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ts              REAL NOT NULL,
    actor           TEXT NOT NULL,
    event           TEXT NOT NULL,
    detail          TEXT NOT NULL,
    conversation_id TEXT
);
CREATE TABLE IF NOT EXISTS authorized_targets (
    target       TEXT PRIMARY KEY,
    confirmed_by TEXT NOT NULL,
    confirmed_at REAL NOT NULL,
    statement    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS memory (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    content    TEXT NOT NULL,
    tags       TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS pending_actions (
    id              TEXT PRIMARY KEY,
    tool            TEXT NOT NULL,
    summary         TEXT NOT NULL,
    payload         TEXT NOT NULL,          -- entrée du tool (JSON)
    status          TEXT NOT NULL,          -- pending | approved | rejected
    result          TEXT,                   -- résultat après exécution (JSON)
    actor           TEXT NOT NULL,
    conversation_id TEXT,
    created_at      REAL NOT NULL,
    resolved_at     REAL
);
"""


@contextmanager
def connect() -> Iterator[sqlite3.Connection]:
    path = get_settings().db_path
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with connect() as conn:
        conn.executescript(SCHEMA)


# --- conversations -----------------------------------------------------------

def create_conversation(title: str) -> str:
    cid = uuid.uuid4().hex
    with connect() as conn:
        conn.execute(
            "INSERT INTO conversations (id, title, created_at) VALUES (?, ?, ?)",
            (cid, title[:80] or "session", time.time()),
        )
    return cid


def conversation_exists(cid: str) -> bool:
    with connect() as conn:
        return conn.execute("SELECT 1 FROM conversations WHERE id = ?", (cid,)).fetchone() is not None


def list_conversations() -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute(
            "SELECT id, title, created_at FROM conversations ORDER BY created_at DESC LIMIT 100"
        ).fetchall()
    return [dict(r) for r in rows]


def delete_conversation(cid: str) -> None:
    with connect() as conn:
        conn.execute("DELETE FROM conversations WHERE id = ?", (cid,))


def add_message(cid: str, role: str, content: list[dict[str, Any]]) -> None:
    with connect() as conn:
        conn.execute(
            "INSERT INTO messages (conversation_id, role, content, created_at) VALUES (?, ?, ?, ?)",
            (cid, role, json.dumps(content, ensure_ascii=False), time.time()),
        )


def load_messages(cid: str) -> list[dict[str, Any]]:
    """Historique au format attendu par l'API Messages."""
    with connect() as conn:
        rows = conn.execute(
            "SELECT role, content FROM messages WHERE conversation_id = ? ORDER BY id", (cid,)
        ).fetchall()
    return [{"role": r["role"], "content": json.loads(r["content"])} for r in rows]


# --- cibles autorisées (garde-fou : scans actifs) ------------------------------

def add_target(target: str, confirmed_by: str, statement: str) -> None:
    with connect() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO authorized_targets (target, confirmed_by, confirmed_at, statement) "
            "VALUES (?, ?, ?, ?)",
            (target, confirmed_by, time.time(), statement),
        )


def remove_target(target: str) -> None:
    with connect() as conn:
        conn.execute("DELETE FROM authorized_targets WHERE target = ?", (target,))


def is_target_authorized(target: str) -> bool:
    with connect() as conn:
        return conn.execute(
            "SELECT 1 FROM authorized_targets WHERE target = ?", (target,)
        ).fetchone() is not None


def list_targets() -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute(
            "SELECT target, confirmed_by, confirmed_at FROM authorized_targets ORDER BY confirmed_at DESC"
        ).fetchall()
    return [dict(r) for r in rows]


# --- mémoire persistante (souvenirs transversaux aux conversations) ------------

def add_memory(content: str, tags: str = "") -> int:
    now = time.time()
    with connect() as conn:
        cur = conn.execute(
            "INSERT INTO memory (content, tags, created_at, updated_at) VALUES (?, ?, ?, ?)",
            (content, tags, now, now),
        )
        return int(cur.lastrowid)


def delete_memory(mem_id: int) -> bool:
    with connect() as conn:
        cur = conn.execute("DELETE FROM memory WHERE id = ?", (mem_id,))
        return cur.rowcount > 0


def recent_memories(limit: int = 24) -> list[dict[str, Any]]:
    """Souvenirs les plus récents (ordre chronologique pour la lecture)."""
    with connect() as conn:
        rows = conn.execute(
            "SELECT id, content, tags, created_at FROM memory ORDER BY id DESC LIMIT ?",
            (max(1, limit),),
        ).fetchall()
    return [dict(r) for r in reversed(rows)]


def search_memories(query: str, limit: int = 30) -> list[dict[str, Any]]:
    """Recherche plein-texte simple (LIKE insensible à la casse) sur contenu et tags."""
    like = f"%{query.strip()}%"
    with connect() as conn:
        rows = conn.execute(
            "SELECT id, content, tags, created_at FROM memory "
            "WHERE content LIKE ? COLLATE NOCASE OR tags LIKE ? COLLATE NOCASE "
            "ORDER BY id DESC LIMIT ?",
            (like, like, max(1, limit)),
        ).fetchall()
    return [dict(r) for r in rows]


def count_memories() -> int:
    with connect() as conn:
        return int(conn.execute("SELECT COUNT(*) FROM memory").fetchone()[0])


# --- actions sortantes en attente de validation de l'utilisateur ---------------

def create_pending_action(action_id: str, tool: str, summary: str, payload: dict[str, Any],
                          actor: str, conversation_id: str | None) -> None:
    with connect() as conn:
        conn.execute(
            "INSERT INTO pending_actions (id, tool, summary, payload, status, actor, "
            "conversation_id, created_at) VALUES (?, ?, ?, ?, 'pending', ?, ?, ?)",
            (action_id, tool, summary, json.dumps(payload, ensure_ascii=False), actor,
             conversation_id, time.time()),
        )


def get_pending_action(action_id: str) -> dict[str, Any] | None:
    with connect() as conn:
        row = conn.execute("SELECT * FROM pending_actions WHERE id = ?", (action_id,)).fetchone()
    if row is None:
        return None
    data = dict(row)
    data["payload"] = json.loads(data["payload"])
    data["result"] = json.loads(data["result"]) if data["result"] else None
    return data


def resolve_pending_action(action_id: str, status: str, result: Any | None = None) -> None:
    with connect() as conn:
        conn.execute(
            "UPDATE pending_actions SET status = ?, result = ?, resolved_at = ? WHERE id = ?",
            (status, json.dumps(result, ensure_ascii=False, default=str) if result is not None else None,
             time.time(), action_id),
        )


def list_pending_actions() -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute(
            "SELECT id, tool, summary, status, created_at FROM pending_actions "
            "WHERE status = 'pending' ORDER BY created_at DESC LIMIT 50"
        ).fetchall()
    return [dict(r) for r in rows]
