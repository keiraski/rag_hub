"""Bootstrap (системные роли, админ, пресеты маскирования) и демо-сценарий (синтетические данные)."""
from __future__ import annotations

import logging

from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import get_settings
from .ingestion.pipeline import start_sync
from .masking.presets import PRESETS
from .models import ApiKey, Grant, MaskingRule, Principal, Role, Source
from .security import hash_key, issue_api_key

log = logging.getLogger("raghub.seed")

SYSTEM_ROLES = {
    "platform_admin": ("Администратор платформы: источники, агенты, роли, правила. Без доступа к содержимому.",
                       ["manage_sources", "manage_policies", "manage_masking", "view_catalog", "view_audit"]),
    "security_officer": ("ИБ-специалист: правила маскирования, политики, журнал аудита. Не меняет знания.",
                         ["manage_masking", "manage_policies", "view_audit"]),
    "knowledge_owner": ("Владелец знаний: источники, каталог, качество индексации.",
                        ["manage_sources", "view_catalog", "view_audit"]),
    "agent": ("Сервисный принципал агента: только поиск/чтение в рамках грантов.", []),
    "user": ("Пользователь: работает через агента в рамках своих прав.", []),
}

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
        db.flush()
    return r


def _principal(db: Session, name: str, kind: str, display: str, roles: list[Role]) -> Principal:
    p = db.scalar(select(Principal).where(Principal.name == name))
    if p is None:
        p = Principal(name=name, kind=kind, display_name=display)
        db.add(p)
    p.roles = roles
    db.flush()
    return p


def _ensure_key(db: Session, p: Principal, raw: str) -> None:
    if not db.scalar(select(ApiKey).where(ApiKey.key_hash == hash_key(raw))):
        issue_api_key(db, p, raw)


def bootstrap(db: Session) -> None:
    s = get_settings()
    roles = {name: _role(db, name, d, a) for name, (d, a) in SYSTEM_ROLES.items()}
    admin = _principal(db, "admin", "user", "Администратор платформы", [roles["platform_admin"]])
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


def seed_demo(db: Session, background: bool = True) -> None:
    if db.scalar(select(Source).where(Source.name == "Wiki компании")):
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
    employee = _role(db, "employee", "Сотрудник: wiki и загруженные файлы до уровня internal", [], system=False)
    employee.grants = [Grant(source_id=wiki.id, actions=["search", "read", "answer"], max_classification="internal"),
                       Grant(source_id=uploads.id, actions=["search", "read", "answer"], max_classification="internal")]
    engineer = _role(db, "engineer", "Инженер: + инженерная документация и GitHub до confidential", [], system=False)
    engineer.grants = [Grant(source_id=None, actions=["search", "read", "answer"], max_classification="confidential")]
    assistant = _role(db, "assistant_agent", "Демо-ассистент: все источники до confidential", [], system=False)
    assistant.grants = [Grant(source_id=None, actions=["search", "read", "answer"], max_classification="confidential")]
    sys_roles["knowledge_owner"].grants = [
        Grant(source_id=None, actions=["search", "read"], max_classification="secret")]
    db.flush()

    bot = _principal(db, "assistant-bot", "agent", "Демо-ассистент", [sys_roles["agent"], assistant])
    _principal(db, "ivan.petrov", "user", "Иван Петров (поддержка)", [sys_roles["user"], employee])
    _principal(db, "maria.ivanova", "user", "Мария Иванова (разработка)", [sys_roles["user"], engineer])
    _principal(db, "guest", "user", "Гость без ролей", [])
    secops = _principal(db, "secops", "user", "Офицер ИБ", [sys_roles["security_officer"]])
    owner = _principal(db, "owner", "user", "Владелец знаний", [sys_roles["knowledge_owner"]])
    db.commit()
    for p in (bot, secops, owner):
        _ensure_key(db, p, DEMO_KEYS[p.name])

    for src in (wiki, eng, gh):
        try:
            start_sync(db, src, background=background)
        except Exception as exc:  # сеть до GitHub может быть недоступна — демо продолжится
            log.warning("initial sync %s failed: %s", src.name, exc)
