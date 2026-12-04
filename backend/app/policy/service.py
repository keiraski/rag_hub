"""Загрузка прав из БД и вычисление списка разрешённых документов (RBAC pre-filtering)."""
from __future__ import annotations

from sqlalchemy import and_, false, not_, or_, select
from sqlalchemy.orm import Session

from ..models import AclRule, ApiKey, Document, Principal, Role
from .engine import AclSpec, Permissions, RoleSpec, build_permissions, for_token


def load_permissions(db: Session, principal: Principal) -> Permissions:
    role_ids = [r.id for r in principal.roles]
    conds = [and_(AclRule.subject_type == "user", AclRule.subject_id == principal.id)]
    if role_ids:
        conds.append(and_(AclRule.subject_type == "role", AclRule.subject_id.in_(role_ids)))
    rules = [AclSpec(r.subject_type, r.subject_id, r.resource_type, r.resource_id, list(r.actions or []),
                     r.effect, r.id) for r in db.scalars(select(AclRule).where(or_(*conds)))]
    roles = [RoleSpec(r.name, r.id, list(r.admin_actions or [])) for r in principal.roles]
    return build_permissions(principal.name, principal.id if principal.kind == "user" else None, roles, rules)


def token_roles(db: Session, key: ApiKey) -> list[Role]:
    ids = list(key.role_ids or [])
    return list(db.scalars(select(Role).where(Role.id.in_(ids)).order_by(Role.name))) if ids else []


def load_token_permissions(db: Session, agent: Principal, key: ApiKey) -> Permissions | None:
    """Права ролей, выданных токену агента. None — у токена нет ролей (агент действует только от имени
    пользователя)."""
    roles = token_roles(db, key)
    if not roles:
        return None
    rules = [AclSpec(r.subject_type, r.subject_id, r.resource_type, r.resource_id, list(r.actions or []),
                     r.effect, r.id)
             for r in db.scalars(select(AclRule).where(AclRule.subject_type == "role",
                                                       AclRule.subject_id.in_([r.id for r in roles])))]
    return for_token(f"{agent.name}[{key.prefix}…]", [RoleSpec(r.name, r.id, []) for r in roles], rules)


def document_condition(perms: Permissions, action: str):
    """SQL-условие «документ разрешён»: (allow на источник ИЛИ на документ ИЛИ владелец) И НЕТ deny;
    со скоупом токена агента — пересечение с правами токена."""
    own = _own_condition(perms, action)
    return and_(own, _own_condition(perms.scope, action)) if perms.scope is not None else own


def _own_condition(perms: Permissions, action: str):
    if perms.admin_isolated:
        return false()
    allow = []
    if perms.allow_src[action]:
        allow.append(Document.source_id.in_(list(perms.allow_src[action])))
    if perms.allow_doc[action]:
        allow.append(Document.id.in_(list(perms.allow_doc[action])))
    if perms.owner_access and perms.user_id:
        allow.append(Document.owner_id == perms.user_id)
    if not allow:
        return false()
    cond = [or_(*allow)]
    if perms.deny_src[action]:
        cond.append(not_(Document.source_id.in_(list(perms.deny_src[action]))))
    if perms.deny_doc[action]:
        cond.append(not_(Document.id.in_(list(perms.deny_doc[action]))))
    return and_(*cond)


def active_documents():
    """Документ виден поиску: проиндексирован, не удалён (soft delete), не заблокирован ИБ."""
    return and_(Document.deleted_at.is_(None), Document.blocked.is_(False), Document.status == "indexed")


def allowed_document_ids(db: Session, perms: Permissions, action: str,
                         source_ids: list[str] | None = None) -> list[str]:
    stmt = select(Document.id).where(active_documents(), document_condition(perms, action))
    if source_ids:
        stmt = stmt.where(Document.source_id.in_(source_ids))
    return list(db.scalars(stmt))
