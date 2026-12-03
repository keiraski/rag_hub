"""Ролевая политика доступа: deny-by-default, роль × источник × действие × классификация.

Чистые функции без БД — легко тестировать. Загрузка из БД — в policy/service.py.
"""
from __future__ import annotations

from dataclasses import dataclass, field

CLASSIFICATIONS = ("public", "internal", "confidential", "secret")
CONTENT_ACTIONS = ("search", "read", "answer")
ADMIN_ACTIONS = ("manage_sources", "manage_policies", "manage_masking", "view_audit", "view_catalog")


def class_level(classification: str | None) -> int:
    try:
        return CLASSIFICATIONS.index(classification or "internal")
    except ValueError:
        return len(CLASSIFICATIONS) - 1  # неизвестная метка — считаем максимально закрытой


@dataclass
class GrantSpec:
    source_id: str | None  # None = все источники
    actions: list[str]
    max_classification: str = "internal"
    id: str | None = None


@dataclass
class RoleSpec:
    name: str
    admin_actions: list[str] = field(default_factory=list)
    grants: list[GrantSpec] = field(default_factory=list)


@dataclass
class Decision:
    allowed: bool
    reason: str
    rule: str


@dataclass
class Permissions:
    principal: str
    roles: list[str]
    admin_actions: set[str] = field(default_factory=set)
    # action -> source_id -> (max_level, rule_ref)
    content: dict[str, dict[str, tuple[int, str]]] = field(default_factory=dict)

    def sources_for(self, action: str) -> dict[str, int]:
        return {s: lvl for s, (lvl, _) in self.content.get(action, {}).items()}

    def check(self, action: str, source_id: str | None = None,
              classification: str | None = None) -> Decision:
        if action in ADMIN_ACTIONS:
            if action in self.admin_actions:
                return Decision(True, f"роль даёт право {action}", f"roles:{','.join(self.roles)}")
            return Decision(False, f"нет административного права {action}", "default-deny")
        if action not in CONTENT_ACTIONS:
            return Decision(False, f"неизвестное действие {action}", "default-deny")
        grant = self.content.get(action, {}).get(source_id or "")
        if grant is None:
            return Decision(False, f"нет гранта '{action}' на источник", "default-deny")
        max_level, rule = grant
        if class_level(classification) > max_level:
            return Decision(
                False,
                f"классификация '{classification}' выше допустимой '{CLASSIFICATIONS[max_level]}'",
                rule,
            )
        return Decision(True, f"грант '{action}' до уровня '{CLASSIFICATIONS[max_level]}'", rule)


def build_permissions(principal: str, roles: list[RoleSpec], all_source_ids: list[str]) -> Permissions:
    perms = Permissions(principal=principal, roles=[r.name for r in roles])
    known = set(all_source_ids)
    for role in roles:
        perms.admin_actions.update(a for a in role.admin_actions if a in ADMIN_ACTIONS)
        for g in role.grants:
            targets = all_source_ids if g.source_id is None else ([g.source_id] if g.source_id in known else [])
            level = class_level(g.max_classification)
            rule = f"role:{role.name}/grant:{g.id or 'n/a'}"
            for action in g.actions:
                if action not in CONTENT_ACTIONS:
                    continue
                bucket = perms.content.setdefault(action, {})
                for sid in targets:
                    if sid not in bucket or bucket[sid][0] < level:
                        bucket[sid] = (level, rule)
    return perms


def intersect(agent: Permissions, user: Permissions) -> Permissions:
    """Агент действует от имени пользователя: права = агент ∩ пользователь, без админ-прав."""
    out = Permissions(
        principal=f"{agent.principal}→{user.principal}",
        roles=[f"agent:{r}" for r in agent.roles] + [f"user:{r}" for r in user.roles],
    )
    for action in CONTENT_ACTIONS:
        a, u = agent.content.get(action, {}), user.content.get(action, {})
        for sid in a.keys() & u.keys():
            lvl = min(a[sid][0], u[sid][0])
            rule = a[sid][1] if a[sid][0] <= u[sid][0] else u[sid][1]
            out.content.setdefault(action, {})[sid] = (lvl, f"{a[sid][1]} ∩ {u[sid][1]} → {rule}")
    return out
