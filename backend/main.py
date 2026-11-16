"""Application FastAPI : API JSON + flux SSE du chat + service de l'interface web.

Lancement :  uvicorn backend.main:app --port 8000
"""
from __future__ import annotations

import json
import re
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import audit, auth, db
from .agent import guardrails
from .agent.loop import run_tool_handler, run_turn
from .config import ROOT, get_settings
from .skills.base import ToolContext, get_registry

FRONTEND = ROOT / "frontend"
REPORTS = ROOT / "data" / "reports"


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    db.init_db()
    get_registry()
    yield


app = FastAPI(title="i'm_me_AI", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    # API : jamais en cache. Interface : revalidée à chaque chargement (sinon une mise à jour
    # du serveur peut rester masquée par une ancienne page).
    response.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api/") else "no-cache"
    return response


# --- Authentification ----------------------------------------------------------

class LoginBody(BaseModel):
    username: str = Field(max_length=100)
    password: str = Field(max_length=500)
    master_key: str = Field(max_length=500)


@app.post("/api/login")
def login(body: LoginBody, request: Request, response: Response):
    ip = request.client.host if request.client else "?"
    if auth.throttle.blocked(ip):
        audit.log("auth.throttled", body.username, {"ip": ip})
        raise HTTPException(429, "Trop de tentatives. Réessaie dans quelques minutes.")
    if not get_settings().auth_configured:
        raise HTTPException(503, "Authentification non configurée : lance « python -m backend.setup ».")
    if not auth.check_credentials(body.username, body.password, body.master_key):
        auth.throttle.fail(ip)
        audit.log("auth.login_failed", body.username, {"ip": ip})
        raise HTTPException(401, "Identifiants invalides.")
    auth.throttle.reset(ip)
    settings = get_settings()
    response.set_cookie(
        auth.COOKIE_NAME, auth.create_session(body.username), httponly=True, samesite="strict",
        secure=settings.cookie_secure, max_age=settings.session_ttl_hours * 3600, path="/")
    audit.log("auth.login", body.username, {"ip": ip})
    return {"username": body.username}


@app.post("/api/logout")
def logout(request: Request, response: Response, user: str = Depends(auth.require_user)):
    auth.destroy_session(request.cookies.get(auth.COOKIE_NAME))
    response.delete_cookie(auth.COOKIE_NAME, path="/")
    audit.log("auth.logout", user)
    return {"ok": True}


@app.get("/api/me")
def me(user: str = Depends(auth.require_user)):
    s = get_settings()
    return {"username": user, "model": s.model, "provider": s.provider}


# --- Skills, audit, cibles -------------------------------------------------------

@app.get("/api/skills")
def skills(user: str = Depends(auth.require_user)):
    return get_registry().describe()


@app.get("/api/audit")
def audit_log(limit: int = 100, user: str = Depends(auth.require_user)):
    return audit.recent(limit)


class TargetBody(BaseModel):
    target: str = Field(max_length=300)
    # L'utilisateur doit cocher explicitement la déclaration : pas de valeur par défaut.
    i_own_or_am_authorized: bool


OWNERSHIP_STATEMENT = ("Je confirme être propriétaire de cette cible ou disposer d'une autorisation "
                       "écrite pour l'auditer.")


@app.get("/api/targets")
def targets(user: str = Depends(auth.require_user)):
    return {"statement": OWNERSHIP_STATEMENT, "targets": db.list_targets()}


@app.post("/api/targets")
def add_target(body: TargetBody, user: str = Depends(auth.require_user)):
    if not body.i_own_or_am_authorized:
        raise HTTPException(400, "La déclaration de propriété ou d'autorisation est obligatoire.")
    target = guardrails.normalize_target(body.target)
    if target is None or guardrails.forbidden_address(target):
        raise HTTPException(400, "Cible invalide ou interdite.")
    db.add_target(target, user, OWNERSHIP_STATEMENT)
    audit.log("target.authorized", user, {"target": target, "statement": OWNERSHIP_STATEMENT})
    return {"target": target}


@app.delete("/api/targets/{target}")
def delete_target(target: str, user: str = Depends(auth.require_user)):
    db.remove_target(target)
    audit.log("target.revoked", user, {"target": target})
    return {"ok": True}


# --- Mémoire persistante ---------------------------------------------------------

@app.get("/api/memory")
def memory(user: str = Depends(auth.require_user)):
    return {"count": db.count_memories(), "memories": list(reversed(db.recent_memories(200)))}


@app.delete("/api/memory/{mem_id}")
def delete_memory(mem_id: int, user: str = Depends(auth.require_user)):
    db.delete_memory(mem_id)
    audit.log("memory.deleted", user, {"id": mem_id})
    return {"ok": True}


# --- Actions sortantes en attente de validation ----------------------------------

class ResolveBody(BaseModel):
    approve: bool


@app.get("/api/actions")
def actions(user: str = Depends(auth.require_user)):
    return db.list_pending_actions()


@app.post("/api/actions/{action_id}/resolve")
async def resolve_action(action_id: str, body: ResolveBody, user: str = Depends(auth.require_user)):
    action = db.get_pending_action(action_id)
    if action is None:
        raise HTTPException(404, "Action introuvable.")
    if action["status"] != "pending":
        raise HTTPException(409, "Action déjà traitée.")

    if not body.approve:
        db.resolve_pending_action(action_id, "rejected")
        audit.log("action.rejected", user, {"id": action_id, "tool": action["tool"]},
                  action["conversation_id"])
        return {"status": "rejected"}

    found = get_registry().find_tool(action["tool"])
    if found is None:
        db.resolve_pending_action(action_id, "rejected", {"error": "Tool absent."})
        raise HTTPException(410, "Le tool de cette action n'existe plus.")
    skill, tool = found
    ctx = ToolContext(actor=user, conversation_id=action["conversation_id"] or "")
    # Exécution par le MÊME chemin que la boucle d'agent (donc même audit).
    audit.log("action.approved", user, {"id": action_id, "tool": tool.name, "summary": action["summary"]},
              action["conversation_id"])
    status, content = await run_tool_handler(tool, skill.name, action["payload"], ctx)
    db.resolve_pending_action(action_id, "approved", content)
    # Trace dans la conversation pour que l'agent ait le résultat en contexte au tour suivant.
    if action["conversation_id"] and db.conversation_exists(action["conversation_id"]):
        note = f"⚙ ACTION VALIDÉE PAR L'UTILISATEUR — « {action['summary']} »\nRésultat ({status}) :\n{content[:4000]}"
        db.add_message(action["conversation_id"], "user", [{"type": "text", "text": note}])
    return {"status": "approved", "result_status": status, "result": content[:4000]}


# --- Conversations -----------------------------------------------------------------

@app.get("/api/conversations")
def conversations(user: str = Depends(auth.require_user)):
    return db.list_conversations()


@app.get("/api/conversations/{cid}")
def conversation(cid: str, user: str = Depends(auth.require_user)):
    if not db.conversation_exists(cid):
        raise HTTPException(404, "Conversation introuvable.")
    out = []
    for msg in db.load_messages(cid):   # on ne renvoie que le texte lisible
        text = "".join(b.get("text", "") for b in msg["content"] if b.get("type") == "text")
        tools = [b["name"] for b in msg["content"] if b.get("type") == "tool_use"]
        if text or tools:
            out.append({"role": msg["role"], "text": text, "tools": tools})
    return out


@app.delete("/api/conversations/{cid}")
def delete_conversation(cid: str, user: str = Depends(auth.require_user)):
    db.delete_conversation(cid)
    audit.log("conversation.deleted", user, {}, cid)
    return {"ok": True}


# --- Chat (SSE) ----------------------------------------------------------------------

class ChatBody(BaseModel):
    message: str = Field(min_length=1, max_length=400_000)
    conversation_id: str | None = Field(default=None, max_length=64)


@app.post("/api/chat")
async def chat(body: ChatBody, user: str = Depends(auth.require_user)):
    cid = body.conversation_id
    if cid and not db.conversation_exists(cid):
        raise HTTPException(404, "Conversation introuvable.")
    if not cid:
        cid = db.create_conversation(body.message.strip().splitlines()[0])

    async def events() -> AsyncIterator[str]:
        yield f"data: {json.dumps({'type': 'conversation', 'id': cid})}\n\n"
        try:
            async for event in run_turn(cid, body.message, user):
                yield f"data: {json.dumps(event, ensure_ascii=False)}\n\n"
        except Exception as exc:   # dernier filet : l'UI reçoit toujours une fin de flux
            audit.log("agent.crash", user, {"error": repr(exc)}, cid)
            yield f"data: {json.dumps({'type': 'error', 'message': 'Erreur interne de l’agent.'})}\n\n"
            yield f"data: {json.dumps({'type': 'done'})}\n\n"

    return StreamingResponse(events(), media_type="text/event-stream",
                             headers={"X-Accel-Buffering": "no"})


# --- Rapports exportés -----------------------------------------------------------------

@app.get("/api/reports/{name}")
def report(name: str, user: str = Depends(auth.require_user)):
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,80}\.md", name):
        raise HTTPException(400, "Nom de rapport invalide.")
    path = REPORTS / name
    if not path.is_file():
        raise HTTPException(404, "Rapport introuvable.")
    return FileResponse(path, media_type="text/markdown; charset=utf-8", filename=name)


# --- Interface web ------------------------------------------------------------------------

@app.get("/")
def index():
    return FileResponse(FRONTEND / "index.html")


app.mount("/static", StaticFiles(directory=FRONTEND), name="static")
