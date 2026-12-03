from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Principal, Source
from .engine import GrantSpec, Permissions, RoleSpec, build_permissions


def role_specs(principal: Principal) -> list[RoleSpec]:
    return [
        RoleSpec(
            name=r.name,
            admin_actions=list(r.admin_actions or []),
            grants=[GrantSpec(g.source_id, list(g.actions or []), g.max_classification, g.id) for g in r.grants],
        )
        for r in principal.roles
    ]


def load_permissions(db: Session, principal: Principal) -> Permissions:
    source_ids = list(db.scalars(select(Source.id)))
    return build_permissions(principal.name, role_specs(principal), source_ids)
