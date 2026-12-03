"""Аутентификация по API-ключу, контекст запроса и проверка административных прав."""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from fastapi import Depends, Header, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit import log_event
from ..db import get_db
from ..models import ApiKey, Principal
from ..policy import Permissions, intersect
from ..policy.service import load_permissions
from ..security import hash_key


@dataclass
class RequestContext:
    request_id: str
    principal: Principal
    principal_name: str
    agent: str | None
    user: str | None
    perms: Permissions
    client_id: str | None


def _deny(db: Session, status: int, reason: str, request: Request, **fields) -> HTTPException:
    log_event(db, "policy_decision", decision="deny", reason=reason, rule="authn",
              action=request.url.path, request_id=uuid.uuid4().hex[:16], **fields)
    return HTTPException(status, detail=reason)


def get_context(
    request: Request,
    db: Session = Depends(get_db),
    x_api_key: str | None = Header(default=None, description="API-ключ агента или пользователя"),
    x_on_behalf_of: str | None = Header(default=None, description="Имя пользователя, от имени которого действует агент"),
    x_client_id: str | None = Header(default=None, description="Идентификатор клиента/сессии (опционально)"),
) -> RequestContext:
    if not x_api_key:
        raise _deny(db, 401, "нет API-ключа (X-API-Key)", request, client_id=x_client_id)
    key = db.scalar(select(ApiKey).where(ApiKey.key_hash == hash_key(x_api_key), ApiKey.revoked.is_(False)))
    principal = db.get(Principal, key.principal_id) if key else None
    if principal is None or not principal.active:
        raise _deny(db, 401, "неверный или отозванный API-ключ", request, client_id=x_client_id)
    key.last_used_at = datetime.now(UTC)
    db.commit()

    perms = load_permissions(db, principal)
    agent = user = None
    if principal.kind == "agent":
        agent = principal.name
        if x_on_behalf_of:
            u = db.scalar(select(Principal).where(Principal.name == x_on_behalf_of, Principal.kind == "user"))
            if u is None or not u.active:
                raise _deny(db, 403, f"неизвестный пользователь '{x_on_behalf_of}'", request,
                            agent=agent, client_id=x_client_id)
            perms = intersect(perms, load_permissions(db, u))
            user = u.name
    else:
        user = principal.name
        if x_on_behalf_of and x_on_behalf_of != principal.name:
            raise _deny(db, 403, "действовать от имени другого пользователя может только агент", request,
                        user=user, client_id=x_client_id)
    return RequestContext(uuid.uuid4().hex[:16], principal, principal.name, agent, user, perms, x_client_id)


_READONLY_POSTS = ("/masking/test", "/masking/preview", "/sources/check", "/policy/check")


def require(*actions: str):
    """Требует хотя бы одно из административных прав."""

    def dep(request: Request, ctx: RequestContext = Depends(get_context), db: Session = Depends(get_db)):
        decisions = [ctx.perms.check(a) for a in actions]
        allowed = next((d for d in decisions if d.allowed), None)
        if allowed is None:
            log_event(db, "policy_decision", ctx, action=f"{request.method} {request.url.path}", decision="deny",
                      reason=decisions[0].reason, rule=decisions[0].rule)
            raise HTTPException(403, detail=f"недостаточно прав: требуется {' или '.join(actions)}")
        # read-only POST (тестер regex, превью, проверка соединения) не засоряют журнал разрешениями
        if request.method != "GET" and not request.url.path.endswith(_READONLY_POSTS):
            log_event(db, "policy_decision", ctx, action=f"{request.method} {request.url.path}", decision="allow",
                      reason=allowed.reason, rule=allowed.rule)
        return ctx

    return dep
