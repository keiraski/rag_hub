"""Аутентификация по API-ключу или токену сессии консоли, контекст запроса и проверка административных прав."""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime

from fastapi import Depends, Header, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import alerts
from ..audit import log_event
from ..db import get_db
from ..models import ApiKey, Principal
from ..policy import Permissions, on_behalf
from ..policy.service import load_permissions, load_token_permissions, token_roles
from ..security import SESSION_PREFIX, hash_key, session_principal_id, verify_session


@dataclass
class RequestContext:
    request_id: str
    principal: Principal
    principal_name: str
    agent: str | None
    user: str | None
    perms: Permissions
    client_id: str | None
    started: float = field(default_factory=time.perf_counter)
    spans: dict = field(default_factory=dict)  # тайминги этапов запроса, мс
    api_key: ApiKey | None = None
    token_roles: list[str] = field(default_factory=list)  # роли, выданные токену агента администратором

    def span(self, name: str, since: float) -> float:
        self.spans[name] = round(self.spans.get(name, 0.0) + (time.perf_counter() - since) * 1000, 1)
        return time.perf_counter()


def _deny(db: Session, status: int, reason: str, request: Request, **fields) -> HTTPException:
    log_event(db, "policy_decision", decision="deny", reason=reason, rule="authn",
              action=request.url.path, request_id=uuid.uuid4().hex[:16], **fields)
    return HTTPException(status, detail=reason)


WEB_AGENT = "web-console"  # встроенный агент веб-консоли: действует от имени вошедшего пользователя


def _authenticate(db: Session, raw: str) -> tuple[Principal | None, bool, ApiKey | None]:
    """Возвращает (принципал, это_сессия_консоли, API-ключ)."""
    if raw.startswith(SESSION_PREFIX):
        parsed = session_principal_id(raw)
        p = db.get(Principal, parsed[0]) if parsed else None
        return (p if p is not None and verify_session(raw, p) else None), True, None
    key = db.scalar(select(ApiKey).where(ApiKey.key_hash == hash_key(raw), ApiKey.revoked.is_(False)))
    if key is None:
        return None, False, None
    key.last_used_at = datetime.now(UTC)
    db.commit()
    return db.get(Principal, key.principal_id), False, key


def get_context(
    request: Request,
    db: Session = Depends(get_db),
    x_api_key: str | None = Header(default=None, description="API-ключ агента/пользователя или токен сессии консоли"),
    x_on_behalf_of: str | None = Header(default=None, description="Имя пользователя, от имени которого действует агент"),
    x_client_id: str | None = Header(default=None, description="Идентификатор клиента/сессии (опционально)"),
    authorization: str | None = Header(default=None, include_in_schema=False),
    x_user_id: str | None = Header(default=None, description="Синоним X-On-Behalf-Of (как в спецификации)"),
) -> RequestContext:
    t0 = time.perf_counter()
    x_on_behalf_of = x_on_behalf_of or x_user_id
    if not x_api_key and authorization and authorization.lower().startswith("bearer "):
        x_api_key = authorization[7:].strip()
    if not x_api_key:
        raise _deny(db, 401, "нет API-ключа (X-API-Key) или токена сессии", request, client_id=x_client_id)
    principal, is_session, key = _authenticate(db, x_api_key)
    if principal is None or not principal.active:
        raise _deny(db, 401, "сессия истекла или неверный/отозванный ключ" if is_session
                    else "неверный или отозванный API-ключ", request, client_id=x_client_id)

    agent = user = None
    granted: list[str] = []
    if principal.kind == "agent":
        # права агента задаёт администратор ролями на токене; с X-User-ID доступ = права пользователя ∩
        # права токена; токен без ролей — агент работает только от имени пользователя
        agent = principal.name
        token_perms = load_token_permissions(db, principal, key) if key is not None else None
        granted = [r.name for r in token_roles(db, key)] if key is not None else []
        perms = token_perms or Permissions(principal=principal.name, roles=[])
        if x_on_behalf_of:
            u = db.scalar(select(Principal).where(Principal.name == x_on_behalf_of, Principal.kind == "user"))
            if u is None or not u.active:
                raise _deny(db, 403, f"неизвестный пользователь '{x_on_behalf_of}'", request,
                            agent=agent, client_id=x_client_id)
            perms = on_behalf(agent, load_permissions(db, u))
            if token_perms is not None:
                perms.scope = token_perms
                perms.roles = perms.roles + [f"token:{n}" for n in granted]
            user = u.name
    else:
        user = principal.name
        if x_on_behalf_of and x_on_behalf_of != principal.name:
            raise _deny(db, 403, "действовать от имени другого пользователя может только агент", request,
                        user=user, client_id=x_client_id)
        perms = load_permissions(db, principal)
        if is_session:
            agent = WEB_AGENT
    ctx = RequestContext(uuid.uuid4().hex[:16], principal, principal.name, agent, user, perms, x_client_id, t0,
                         api_key=key, token_roles=granted)
    ctx.span("auth", t0)
    return ctx


_READONLY_POSTS = ("/masking/test", "/masking/preview", "/sources/check", "/acl/check", "/llm/test")


def require(*actions: str):
    """Требует хотя бы одно из административных прав."""

    def dep(request: Request, ctx: RequestContext = Depends(get_context), db: Session = Depends(get_db)):
        decisions = [ctx.perms.check(a) for a in actions]
        allowed = next((d for d in decisions if d.allowed), None)
        if allowed is None:
            log_event(db, "policy_decision", ctx, action=f"{request.method} {request.url.path}", decision="deny",
                      reason=decisions[0].reason, rule=decisions[0].rule)
            alerts.on_deny(db, ctx, f"{request.method} {request.url.path}: нет права {' / '.join(actions)}")
            raise HTTPException(403, detail=f"недостаточно прав: требуется {' или '.join(actions)}")
        # read-only POST (тестер regex, превью, проверка соединения) не засоряют журнал разрешениями
        if request.method != "GET" and not request.url.path.endswith(_READONLY_POSTS):
            log_event(db, "policy_decision", ctx, action=f"{request.method} {request.url.path}", decision="allow",
                      reason=allowed.reason, rule=allowed.rule)
        return ctx

    return dep
