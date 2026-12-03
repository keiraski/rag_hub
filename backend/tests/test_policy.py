"""Движок политики (без БД): deny-by-default, explicit deny wins, владелец, изоляция администратора."""
from app.policy import AclSpec, RoleSpec, build_permissions, on_behalf

EMP = RoleSpec("employee", "r-emp")
ENG = RoleSpec("engineer", "r-eng")
ADMIN = RoleSpec("platform_admin", "r-adm", ["manage_sources", "manage_acl"])
SECOPS = RoleSpec("security_officer", "r-sec", ["manage_masking", "view_audit"])


def allow(subject, resource, rtype="source", stype="role", actions=("search", "read")):
    return AclSpec(stype, subject, rtype, resource, list(actions), "allow", f"{subject}-{resource}")


def deny(subject, resource, rtype="document", stype="role"):
    return AclSpec(stype, subject, rtype, resource, ["search", "read"], "deny", f"deny-{subject}-{resource}")


def test_deny_by_default():
    p = build_permissions("guest", "u1", [], [])
    d = p.check("read", "wiki", "doc1")
    assert not d.allowed and d.rule == "default-deny"
    assert not p.check("view_audit").allowed


def test_allow_on_source_and_document():
    p = build_permissions("ivan", "u1", [EMP], [allow("r-emp", "wiki"), allow("r-emp", "doc9", "document")])
    assert p.check("read", "wiki", "doc1").allowed
    assert p.check("search", "eng", "doc9").allowed  # разрешение на конкретный документ
    assert not p.check("read", "eng", "doc2").allowed
    assert not p.check("manage_acl", "wiki", "doc1").allowed  # действие не выдано


def test_explicit_deny_wins():
    rules = [allow("r-eng", "eng"), deny("r-eng", "secret-doc")]
    p = build_permissions("maria", "u2", [ENG], rules)
    assert p.check("read", "eng", "adr").allowed
    d = p.check("read", "eng", "secret-doc")
    assert not d.allowed and d.rule.startswith("acl:deny") and "явный запрет" in d.reason
    # deny на источник сильнее allow на документ
    p2 = build_permissions("maria", "u2", [ENG], [allow("r-eng", "x", "document"), deny("r-eng", "eng", "source")])
    assert not p2.check("read", "eng", "x").allowed


def test_owner_access_and_deny_over_owner():
    p = build_permissions("owner", "u-own", [RoleSpec("knowledge_owner", "r-own")], [])
    assert p.check("read", "eng", "d1", owner_id="u-own").allowed
    assert not p.check("read", "eng", "d1", owner_id="other").allowed
    p2 = build_permissions("owner", "u-own", [], [deny("u-own", "d1", stype="user")])
    assert not p2.check("read", "eng", "d1", owner_id="u-own").allowed


def test_admin_isolation():
    rules = [allow("r-adm", "wiki"), allow("r-eng", "wiki")]
    only_admin = build_permissions("admin", "a", [ADMIN], rules)
    assert only_admin.admin_isolated  # ACL на роль platform_admin игнорируется
    d = only_admin.check("read", "wiki", "doc", owner_id="a")
    assert not d.allowed and d.rule == "admin_content_isolation"
    assert only_admin.check("manage_acl").allowed
    with_role = build_permissions("admin", "a", [ADMIN, ENG], rules)
    assert not with_role.admin_isolated and with_role.check("read", "wiki", "doc").allowed
    assert not with_role.check("read", "eng", "doc3", owner_id="a").allowed  # владение админу не даёт доступа
    sec = build_permissions("secops", "s", [SECOPS], [allow("r-sec", "wiki")])
    assert not sec.check("read", "wiki", "doc").allowed  # роль ИБ не даёт содержимого


def test_agent_takes_user_rights():
    """Агент — не роль: от имени пользователя получает ровно его права к содержимому и ни одного админ-права."""
    user = build_permissions("ivan", "u1", [RoleSpec("employee", "r-emp", ["view_audit"])],
                             [allow("r-emp", "wiki"), deny("r-emp", "hr-doc")])
    eff = on_behalf("bot", user)
    assert eff.check("read", "wiki", "x").allowed
    assert not eff.check("read", "wiki", "hr-doc").allowed
    assert not eff.check("read", "eng", "y").allowed
    assert not eff.admin_actions and not eff.check("view_audit").allowed
