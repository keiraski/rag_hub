from app.policy import GrantSpec, RoleSpec, build_permissions, on_behalf

SRC = ["wiki", "eng", "gh"]


def perms(*roles):
    return build_permissions("p", list(roles), SRC)


def test_default_deny():
    p = perms()
    d = p.check("read", "wiki", "public")
    assert not d.allowed and d.rule == "default-deny"
    assert not p.check("manage_sources").allowed


def test_grant_and_classification_ceiling():
    p = perms(RoleSpec("employee", grants=[GrantSpec("wiki", ["search", "read"], "internal")]))
    assert p.check("read", "wiki", "internal").allowed
    assert not p.check("read", "wiki", "confidential").allowed
    assert not p.check("answer", "wiki", "public").allowed  # действие не выдано
    assert not p.check("read", "eng", "public").allowed  # источник не выдан


def test_wildcard_grant_and_max_of_roles():
    p = perms(RoleSpec("a", grants=[GrantSpec(None, ["read"], "internal")]),
              RoleSpec("b", grants=[GrantSpec("eng", ["read"], "confidential")]))
    assert set(p.sources_for("read")) == set(SRC)
    assert p.check("read", "eng", "confidential").allowed
    assert not p.check("read", "wiki", "confidential").allowed


def test_agent_takes_user_rights():
    """Агент — не роль: от имени пользователя получает ровно его права к содержимому и ни одного админ-права."""
    user = perms(RoleSpec("emp", admin_actions=["view_audit"],
                          grants=[GrantSpec("wiki", ["search", "read", "answer"], "secret")]))
    eff = on_behalf("bot", user)
    assert set(eff.sources_for("read")) == {"wiki"}
    assert eff.check("read", "wiki", "secret").allowed
    assert not eff.check("read", "eng", "internal").allowed  # нет у пользователя
    assert not eff.admin_actions and not eff.check("view_audit").allowed


def test_admin_has_no_content_access():
    admin = perms(RoleSpec("platform_admin", admin_actions=["manage_sources", "manage_policies"]))
    assert admin.check("manage_sources").allowed
    assert not admin.check("read", "wiki", "public").allowed
