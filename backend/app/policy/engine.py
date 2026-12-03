"""Ролевая политика доступа: deny-by-default, роль × источник × действие × классификация.

Чистые функции без БД — легко тестировать. Загрузка из БД — в policy/service.py.
"""
from __future__ import annotations

from dataclasses import dataclass, field

CLASSIFICATIONS = ("public", "internal", "confidential", "secret")
CONTENT_ACTIONS = ("search", "read", "answer")
ADMIN_ACTIONS = ("manage_sources", "manage_users", "manage_policies", "manage_masking", "view_audit", "view_catalog")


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


def on_behalf(agent_name: str, user: Permissions) -> Permissions:
    """Агент не имеет собственных прав: действуя от имени пользователя, он получает ровно его права к
    содержимому и никаких административных."""
    return Permissions(principal=f"{agent_name}→{user.principal}", roles=list(user.roles),
                       content={a: dict(m) for a, m in user.content.items()})
