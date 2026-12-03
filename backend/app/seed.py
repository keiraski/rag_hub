"""Bootstrap (системные роли, админ, пресеты маскирования) и демо-сценарий (синтетические данные)."""
from __future__ import annotations

import logging

from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import get_settings
from .ingestion.pipeline import start_sync
from .masking.presets import PRESETS
from .models import ApiKey, Grant, MaskingRule, Principal, Role, Source
from .security import hash_key, hash_password, issue_api_key

log = logging.getLogger("raghub.seed")

SYSTEM_ROLES = {
    "platform_admin": ("Администратор платформы: источники, агенты, пользователи, роли, правила. "
                       "Содержимое знаний — только через отдельную роль доступа.",
                       ["manage_sources", "manage_users", "manage_policies", "manage_masking", "view_catalog",
                        "view_audit"]),
    "security_officer": ("ИБ-специалист: правила маскирования, политики доступа, срабатывания и журнал аудита. "
                         "Не меняет содержимое знаний.",
                         ["manage_masking", "manage_policies", "view_audit"]),
    "knowledge_owner": ("Владелец знаний: источники, каталог, качество индексации.",
                        ["manage_sources", "view_catalog", "view_audit"]),
    "user": ("Пользователь: работает через агента в рамках своих прав.", []),
}
OBSOLETE_SYSTEM_ROLES = ("agent",)  # агент — не роль: он берёт права пользователя

# демо-ключи: только для локального демо с синтетическими данными
DEMO_KEYS = {
    "assistant-bot": "rh_demo_assistant",
    "secops": "rh_demo_secops",
    "owner": "rh_demo_owner",
}


def _role(db: Session, name: str, description: str, admin_actions: list[str], system: bool = True) -> Role:
    r = db.scalar(select(Role).where(Role.name == name))
    if r is None:
        r = Role(name=name, description=description, admin_actions=admin_actions, is_system=system)
        db.add(r)
    elif system:  # системные роли синхронизируются с кодом при каждом старте
        r.description, r.admin_actions = description, admin_actions
    db.flush()
    return r


def _principal(db: Session, name: str, kind: str, display: str, roles: list[Role],
               password: str | None = None) -> Principal:
    p = db.scalar(select(Principal).where(Principal.name == name))
    if p is None:
        p = Principal(name=name, kind=kind, display_name=display)
        db.add(p)
    p.roles = roles
    if password and not p.password_hash:
        p.password_hash = hash_password(password)
    db.flush()
    return p


def _ensure_key(db: Session, p: Principal, raw: str) -> None:
    if not db.scalar(select(ApiKey).where(ApiKey.key_hash == hash_key(raw))):
        issue_api_key(db, p, raw)


def bootstrap(db: Session) -> None:
    s = get_settings()
    roles = {name: _role(db, name, d, a) for name, (d, a) in SYSTEM_ROLES.items()}
    for name in OBSOLETE_SYSTEM_ROLES:
        old = db.scalar(select(Role).where(Role.name == name, Role.is_system.is_(True)))
        if old is not None:
            db.delete(old)
    admin = db.scalar(select(Principal).where(Principal.name == "admin"))
    admin = _principal(db, "admin", "user", "Администратор платформы",
                       admin.roles if admin and admin.roles else [roles["platform_admin"]],
                       password=s.bootstrap_admin_password)
    db.commit()
    _ensure_key(db, admin, s.bootstrap_admin_key)
    if not db.scalar(select(MaskingRule).limit(1)):
        for spec in PRESETS:
            db.add(MaskingRule(name=spec.name, description=spec.__dict__.get("description"),
                               entity_type=spec.entity_type, pattern=spec.pattern, flags=spec.flags,
                               action=spec.action, action_param=spec.action_param, scope=spec.scope,
                               priority=spec.priority, exceptions=spec.exceptions, validator=spec.validator,
                               enabled=True, is_preset=True))
        db.commit()


DEMO_USERS = ("ivan.petrov", "maria.ivanova", "guest", "secops", "owner")


def _ensure_demo_passwords(db: Session) -> None:
    for p in db.scalars(select(Principal).where(Principal.name.in_(DEMO_USERS))):
        if not p.password_hash:
            p.password_hash = hash_password(get_settings().demo_password)
    db.commit()


def seed_demo(db: Session, background: bool = True) -> None:
    if db.scalar(select(Source).where(Source.name == "Wiki компании")):
        _ensure_demo_passwords(db)  # БД, засеянная до появления входа по паролю
        return
    s = get_settings()
    wiki = Source(name="Wiki компании", type="files", config={"path": "wiki"}, default_classification="internal")
    eng = Source(name="Инженерная документация", type="files", config={"path": "engineering"},
                 default_classification="confidential")
    uploads = Source(name="Загруженные файлы", type="files", config={}, default_classification="internal")
    gh = Source(name="GitHub: rag_hub", type="github",
                config={"repo": "keiraski/rag_hub", "extensions": [".md"], "include_issues": True},
                default_classification="internal")
    sources = [wiki, eng, uploads, gh]
    if s.notion_token:
        sources.append(Source(name="Notion", type="notion", config={}, default_classification="internal"))
    db.add_all(sources)
    db.flush()

    sys_roles = {r.name: r for r in db.scalars(select(Role))}
    full = ["search", "read", "answer"]
    # роли доступа: строка матрицы «роль × источник → потолок классификации»
    employee = _role(db, "employee", "Сотрудник: wiki и загруженные файлы до уровня internal", [], system=False)
    employee.grants = [Grant(source_id=src.id, actions=full, max_classification="internal")
                       for src in (wiki, uploads)]
    engineer = _role(db, "engineer", "Инженер: все источники до уровня confidential", [], system=False)
    engineer.grants = [Grant(source_id=src.id, actions=full, max_classification="confidential")
                       for src in sources]
    db.flush()

    pw = s.demo_password
    bot = _principal(db, "assistant-bot", "agent", "Демо-ассистент (агент, права — от пользователя)", [])
    _principal(db, "ivan.petrov", "user", "Иван Петров (поддержка)", [sys_roles["user"], employee], pw)
    _principal(db, "maria.ivanova", "user", "Мария Иванова (разработка)", [sys_roles["user"], engineer], pw)
    _principal(db, "guest", "user", "Гость без ролей доступа", [sys_roles["user"]], pw)
    secops = _principal(db, "secops", "user", "Офицер ИБ", [sys_roles["security_officer"]], pw)
    owner = _principal(db, "owner", "user", "Владелец знаний", [sys_roles["knowledge_owner"]], pw)
    db.commit()
    for p in (bot, secops, owner):
        _ensure_key(db, p, DEMO_KEYS[p.name])

    for src in (wiki, eng, gh):
        try:
            start_sync(db, src, background=background)
        except Exception as exc:  # сеть до GitHub может быть недоступна — демо продолжится
            log.warning("initial sync %s failed: %s", src.name, exc)
