"""Вход в веб-консоль по логину и паролю: выдаёт подписанный токен сессии (передаётся как X-API-Key)."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit import log_event
from ..config import get_settings
from ..db import get_db
from ..models import Principal
from ..policy.service import load_permissions
from ..security import issue_session, verify_password

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

# персона консоли определяется системной ролью (первая подходящая по старшинству)
PERSONAS = [
    ("platform_admin", "admin", "Администратор платформы"),
    ("security_officer", "secops", "ИБ-специалист"),
    ("knowledge_owner", "owner", "Владелец знаний"),
]


def persona_of(role_names: list[str]) -> tuple[str, str]:
    for role, pid, label in PERSONAS:
        if role in role_names:
            return pid, label
    return "user", "Пользователь"


class LoginIn(BaseModel):
    username: str = Field(..., min_length=1, max_length=128)
    password: str = Field(..., min_length=1, max_length=256)


@router.post("/login", summary="Вход в консоль: токен сессии")
def login(body: LoginIn, db: Session = Depends(get_db)):
    p = db.scalar(select(Principal).where(Principal.name == body.username.strip(), Principal.kind == "user"))
    rid = uuid.uuid4().hex[:16]
    if p is None or not p.active or not verify_password(body.password, p.password_hash):
        log_event(db, "auth", action="login", decision="deny", user=body.username[:128], request_id=rid,
                  reason="неверный логин или пароль", rule="authn", client_id="rag-hub-web")
        raise HTTPException(401, detail="неверный логин или пароль")
    token, exp = issue_session(p)
    roles = [r.name for r in p.roles]
    persona, label = persona_of(roles)
    log_event(db, "auth", action="login", decision="allow", user=p.name, roles=roles, request_id=rid,
              reason=f"вход в консоль: {label}", rule="authn", client_id="rag-hub-web")
    perms = load_permissions(db, p)
    return {"token": token, "expires_at": exp, "name": p.name, "display_name": p.display_name, "roles": roles,
            "persona": persona, "persona_label": label, "admin_actions": sorted(perms.admin_actions)}


@router.get("/accounts", summary="Демо-учётные записи для экрана входа (только при SEED_DEMO)")
def demo_accounts(db: Session = Depends(get_db)):
    s = get_settings()
    if not s.seed_demo:
        return {"demo": False, "accounts": []}
    order = ["admin", "secops", "ivan.petrov", "maria.ivanova", "guest", "owner"]
    users = {p.name: p for p in db.scalars(select(Principal).where(Principal.name.in_(order)))}
    accounts = []
    for name in order:
        p = users.get(name)
        if p is None or not p.active or not p.password_hash:
            continue
        roles = [r.name for r in p.roles]
        persona, label = persona_of(roles)
        accounts.append({"name": name, "display_name": p.display_name, "persona": persona, "persona_label": label,
                         "access_roles": [r.name for r in p.roles if not r.is_system],
                         "password_hint": "BOOTSTRAP_ADMIN_PASSWORD из .env" if name == "admin" else s.demo_password})
    return {"demo": True, "accounts": accounts}
