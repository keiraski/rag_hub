"""Bootstrap (системные роли, админ, DLP-пресеты) и демо-сценарий (синтетические данные)."""
from __future__ import annotations

import logging

from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import get_settings
from .ingestion.pipeline import start_sync
from .masking.presets import PRESETS
from .models import AclRule, ApiKey, MaskingRule, Principal, Role, Source
from .security import hash_key, hash_password, issue_api_key

log = logging.getLogger("raghub.seed")

# Матрица ролей по спецификации: разделение обязанностей; содержимое знаний — только через ACL.
SYSTEM_ROLES = {
    "platform_admin": ("Администратор платформы: источники, пользователи, агенты и API-ключи, ACL и флаги на все "
                       "документы, системный статус и KPI. Содержимое — только через отдельную роль чтения.",
                       ["manage_sources", "manage_users", "manage_acl", "manage_flags", "upload_documents",
                        "view_catalog", "view_metrics", "manage_platform"]),
    "security_officer": ("ИБ-специалист: глобальные DLP-правила, аудит, Светофор 🟢🟠🔴, заявки на флаги, блокировка "
                         "документа, Denied Demand. Не читает и не меняет содержимое знаний.",
                         ["manage_masking", "view_audit", "view_security", "view_denied_demand", "view_metrics",
                          "view_catalog"]),
    "knowledge_owner": ("Владелец знаний: загрузка файлов, права, флаги и локальные regex своих документов, "
                        "входящие заявки ИБ.", ["upload_documents", "view_catalog"]),
    "user": ("Пользователь: работает через агента строго в рамках acl_rules (deny-by-default).", []),
}
OBSOLETE_SYSTEM_ROLES = ("agent",)  # агент — не роль: он наследует права пользователя

# демо-ключи: только для локального демо с синтетическими данными
DEMO_KEYS = {"assistant-bot": "rh_demo_assistant", "secops": "rh_demo_secops", "owner": "rh_demo_owner"}
# токен агента со своей ролью доступа (задаётся администратором на токене): MCP-подключение без X-User-ID
DEMO_TOKEN_AGENTS = {"support-bot": ("rh_demo_support", "Токен бота поддержки", ["employee"])}
DEMO_USERS = ("ivan.petrov", "maria.ivanova", "guest", "secops", "owner")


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
            db.add(MaskingRule(name=spec.name, description=spec.description, flag_code=spec.flag_code,
                               entity_type=spec.entity_type, pattern=spec.pattern, flags=spec.flags,
                               action=spec.action, action_param=spec.action_param, scope=spec.scope,
                               priority=spec.priority, exceptions=spec.exceptions, validator=spec.validator,
                               is_global_safety_net=True, severity_if_unflagged=spec.severity_if_unflagged,
                               enabled=True, is_preset=True, created_by="bootstrap"))
        db.commit()


def _allow(db: Session, role: Role, source: Source) -> None:
    db.add(AclRule(subject_type="role", subject_id=role.id, resource_type="source", resource_id=source.id,
                   actions=["search", "read"], effect="allow", granted_by="seed"))


def seed_demo(db: Session, background: bool = True) -> None:
    if db.scalar(select(Source).where(Source.name == "Wiki компании")):
        return
    s = get_settings()
    sys_roles = {r.name: r for r in db.scalars(select(Role))}
    employee = _role(db, "employee", "Сотрудник: Wiki и загруженные файлы", [], system=False)
    engineer = _role(db, "engineer", "Инженер: все источники, кроме явно запрещённых документов", [], system=False)

    pw = s.demo_password
    bot = _principal(db, "assistant-bot", "agent", "Демо-ассистент (без ролей на токене: права — от пользователя)", [])
    support = _principal(db, "support-bot", "agent", "Агент поддержки (роль employee на токене)", [])
    _principal(db, "ivan.petrov", "user", "Иван Петров (поддержка)", [sys_roles["user"], employee], pw)
    _principal(db, "maria.ivanova", "user", "Мария Иванова (разработка)", [sys_roles["user"], engineer], pw)
    _principal(db, "guest", "user", "Гость без прав доступа", [sys_roles["user"]], pw)
    secops = _principal(db, "secops", "user", "Офицер ИБ", [sys_roles["security_officer"]], pw)
    owner = _principal(db, "owner", "user", "Владелец знаний", [sys_roles["knowledge_owner"]], pw)

    def src(name: str, type_: str, config: dict) -> Source:
        x = Source(name=name, type=type_, owner_id=owner.id)
        x.set_config(config)
        db.add(x)
        return x

    wiki = src("Wiki компании", "files", {"path": "wiki"})
    eng = src("Инженерная документация", "files", {"path": "engineering"})
    uploads = src("Загруженные файлы", "files", {})
    gh = src("GitHub: rag_hub", "github", {"repo": "keiraski/rag_hub", "paths": ["README.md", "docs/"], "extensions": [".md"],
                                         "include_issues": True})
    sources = [wiki, eng, uploads, gh]
    if s.notion_token:
        sources.append(src("Notion", "notion", {}))
    db.flush()
    for x in (wiki, uploads):
        _allow(db, employee, x)
    for x in sources:
        _allow(db, engineer, x)
    db.commit()
    for p in (bot, secops, owner):
        _ensure_key(db, p, DEMO_KEYS[p.name])
    raw, label, role_names = DEMO_TOKEN_AGENTS["support-bot"]
    if not db.scalar(select(ApiKey).where(ApiKey.key_hash == hash_key(raw))):
        roles = {"employee": employee, "engineer": engineer}
        issue_api_key(db, support, raw, label=label, role_ids=[roles[n].id for n in role_names])

    for x in (wiki, eng, gh) if s.demo_sync_github else (wiki, eng):
        try:
            start_sync(db, x, background=background)
        except Exception as exc:  # сеть до GitHub может быть недоступна — демо продолжится
            log.warning("initial sync %s failed: %s", x.name, exc)
