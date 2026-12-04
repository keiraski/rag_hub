"""Политика доступа: deny-by-default, двухуровневый ACL (источник / документ), explicit deny wins,
права владельца документа, изоляция platform_admin от содержимого.

Чистые функции без БД — легко тестировать. Загрузка из БД и SQL-фильтр — в policy/service.py.
"""
from __future__ import annotations

from dataclasses import dataclass, field

CONTENT_ACTIONS = ("search", "read")
RESOURCE_ACTIONS = ("search", "read", "manage_acl", "manage_flags")
ADMIN_ACTIONS = (
    "manage_sources", "manage_users", "manage_acl", "manage_flags", "manage_masking", "upload_documents",
    "view_catalog", "view_metrics", "view_audit", "view_security", "view_denied_demand", "manage_platform",
)
# системные роли, которые сами по себе никогда не дают доступа к содержимому знаний
CONTENT_ISOLATED_ROLES = ("platform_admin", "security_officer")


@dataclass
class AclSpec:
    subject_type: str  # role | user
    subject_id: str
    resource_type: str  # source | document
    resource_id: str
    actions: list[str]
    effect: str = "allow"
    id: str | None = None


@dataclass
class RoleSpec:
    name: str
    id: str | None = None
    admin_actions: list[str] = field(default_factory=list)


@dataclass
class Decision:
    allowed: bool
    reason: str
    rule: str


def _bucket() -> dict[str, dict[str, str]]:
    return {a: {} for a in RESOURCE_ACTIONS}


@dataclass
class Permissions:
    principal: str
    roles: list[str]
    user_id: str | None = None
    admin_actions: set[str] = field(default_factory=set)
    # action -> resource_id -> rule_ref
    allow_src: dict[str, dict[str, str]] = field(default_factory=_bucket)
    deny_src: dict[str, dict[str, str]] = field(default_factory=_bucket)
    allow_doc: dict[str, dict[str, str]] = field(default_factory=_bucket)
    deny_doc: dict[str, dict[str, str]] = field(default_factory=_bucket)
    owner_access: bool = True
    admin_isolated: bool = False  # platform_admin без отдельной роли чтения
    # скоуп токена агента: если задан, доступ = права пользователя ∩ права ролей токена
    scope: Permissions | None = None

    def has_content_rules(self) -> bool:
        return any(self.allow_src[a] or self.allow_doc[a] for a in CONTENT_ACTIONS)

    def check(self, action: str, source_id: str | None = None, document_id: str | None = None,
              owner_id: str | None = None) -> Decision:
        decision = self._check(action, source_id, document_id, owner_id)
        if not decision.allowed or self.scope is None or action in ADMIN_ACTIONS:
            return decision
        limit = self.scope.check(action, source_id, document_id, owner_id)
        if not limit.allowed:
            return Decision(False, f"вне скоупа токена агента: {limit.reason}", limit.rule)
        return decision

    def _check(self, action: str, source_id: str | None, document_id: str | None,
               owner_id: str | None) -> Decision:
        if action in ADMIN_ACTIONS:
            if action in self.admin_actions:
                return Decision(True, f"роль даёт право {action}", f"roles:{','.join(self.roles)}")
            return Decision(False, f"нет административного права {action}", "default-deny")
        if action not in RESOURCE_ACTIONS:
            return Decision(False, f"неизвестное действие {action}", "default-deny")
        if self.admin_isolated and action in CONTENT_ACTIONS:
            return Decision(False, "администратор платформы не имеет доступа к содержимому без отдельной роли "
                                   "чтения", "admin_content_isolation")
        # explicit deny wins
        if document_id and document_id in self.deny_doc[action]:
            return Decision(False, f"явный запрет '{action}' на документ", self.deny_doc[action][document_id])
        if source_id and source_id in self.deny_src[action]:
            return Decision(False, f"явный запрет '{action}' на источник", self.deny_src[action][source_id])
        if document_id and document_id in self.allow_doc[action]:
            return Decision(True, f"разрешение '{action}' на документ", self.allow_doc[action][document_id])
        if source_id and source_id in self.allow_src[action]:
            return Decision(True, f"разрешение '{action}' на источник", self.allow_src[action][source_id])
        if owner_id and self.owner_access and self.user_id and owner_id == self.user_id:
            return Decision(True, "владелец документа", "owner")
        return Decision(False, f"нет разрешения '{action}' (deny-by-default)", "default-deny")


def build_permissions(principal: str, user_id: str | None, roles: list[RoleSpec],
                      rules: list[AclSpec]) -> Permissions:
    names = [r.name for r in roles]
    perms = Permissions(principal=principal, roles=names, user_id=user_id)
    for r in roles:
        perms.admin_actions.update(a for a in r.admin_actions if a in ADMIN_ACTIONS)
    # роли, через которые разрешено получать содержимое (изолированные системные роли не считаются)
    content_role_ids = {r.id for r in roles if r.id and r.name not in CONTENT_ISOLATED_ROLES}
    perms.owner_access = not any(n in CONTENT_ISOLATED_ROLES for n in names)
    for rule in rules:
        applies = (rule.subject_type == "role" and rule.subject_id in content_role_ids) or \
                  (rule.subject_type == "user" and user_id and rule.subject_id == user_id)
        if not applies:
            continue
        ref = f"acl:{rule.id or 'n/a'}"
        target = {("source", "allow"): perms.allow_src, ("source", "deny"): perms.deny_src,
                  ("document", "allow"): perms.allow_doc, ("document", "deny"): perms.deny_doc}.get(
            (rule.resource_type, rule.effect))
        if target is None:
            continue
        for action in rule.actions:
            if action in RESOURCE_ACTIONS:
                target[action].setdefault(rule.resource_id, ref)
    # изоляция администратора: только platform_admin без отдельной роли с выданными скоупами
    perms.admin_isolated = "platform_admin" in names and not perms.has_content_rules()
    return perms


def for_token(agent_name: str, roles: list[RoleSpec], rules: list[AclSpec]) -> Permissions:
    """Права токена агента: только роли доступа, выданные администратором этому токену. Административных
    действий и прав владельца у агента нет; deny-by-default, explicit deny wins — как у пользователя."""
    content_roles = [RoleSpec(r.name, r.id, []) for r in roles if r.name not in CONTENT_ISOLATED_ROLES]
    perms = build_permissions(agent_name, None, content_roles, rules)
    perms.owner_access = False
    return perms


def on_behalf(agent_name: str, user: Permissions) -> Permissions:
    """Агент не имеет собственных прав: действуя от имени пользователя, он получает ровно его права
    к содержимому и никаких административных."""
    def copy(b):
        return {a: dict(m) for a, m in b.items()}

    return Permissions(principal=f"{agent_name}→{user.principal}", roles=list(user.roles), user_id=user.user_id,
                       allow_src=copy(user.allow_src), deny_src=copy(user.deny_src),
                       allow_doc=copy(user.allow_doc), deny_doc=copy(user.deny_doc),
                       owner_access=user.owner_access, admin_isolated=user.admin_isolated)
