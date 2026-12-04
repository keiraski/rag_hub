"""Модель знаний: документ → фрагмент → сущность → права → версия.

Исходный текст хранится полностью (document_versions.raw_content, chunks.text) и никогда не отдаётся
без DLP: маскирование применяется на лету при выдаче. Для поиска и эмбеддингов используется
search_text — копия, из которой вычищены чувствительные значения (гигиена индекса).
"""
import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    Computed,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Table,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .config import get_settings
from .crypto import decrypt_json, encrypt_json
from .db import Base

SCHEMA_VERSION = "3"
_PG = get_settings().is_postgres


def _uuid() -> str:
    return uuid.uuid4().hex


def _now() -> datetime:
    return datetime.now(UTC)


if _PG:
    from pgvector.sqlalchemy import Vector
    from sqlalchemy.dialects.postgresql import TSVECTOR

    # без фиксированной размерности: модель хранится рядом, HNSW строится частичным индексом по модели
    EmbeddingType = Vector()
else:
    EmbeddingType = JSON()


class SchemaMeta(Base):
    __tablename__ = "schema_meta"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(String(256))


# ---------- Источники ----------

class Source(Base):
    __tablename__ = "sources"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    type: Mapped[str] = mapped_column(String(32))  # files | github | notion
    # конфигурация и токен — только в зашифрованном виде (AES-256-GCM)
    config_encrypted: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    schedule: Mapped[str | None] = mapped_column(String(64), nullable=True)  # hourly | daily | cron «m h * * *»
    status: Mapped[str] = mapped_column(String(32), default="new")  # new|syncing|ready|error
    progress: Mapped[float] = mapped_column(Float, default=0.0)
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    owner_id: Mapped[str | None] = mapped_column(String(32), nullable=True)  # владелец новых документов
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    def _blob(self) -> dict:
        return decrypt_json(self.config_encrypted)

    @property
    def config(self) -> dict:
        return self._blob().get("config") or {}

    @property
    def secret(self) -> str | None:
        return self._blob().get("secret")

    def set_config(self, config: dict | None = None, secret: str | None = None, keep_secret: bool = True) -> None:
        cur = self._blob() if self.config_encrypted else {}
        new_secret = secret if secret else (cur.get("secret") if keep_secret else None)
        self.config_encrypted = encrypt_json({"config": config if config is not None else cur.get("config") or {},
                                              "secret": new_secret})


class SyncJob(Base):
    __tablename__ = "sync_jobs"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    source_id: Mapped[str] = mapped_column(ForeignKey("sources.id", ondelete="CASCADE"))
    status: Mapped[str] = mapped_column(String(32), default="queued")  # queued|running|done|failed
    progress: Mapped[float] = mapped_column(Float, default=0.0)
    stats: Mapped[dict] = mapped_column(JSON, default=dict)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


# ---------- Документы, версии, флаги, мягкое удаление ----------

class Document(Base):
    __tablename__ = "documents"
    __table_args__ = (UniqueConstraint("source_id", "external_id"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    source_id: Mapped[str] = mapped_column(ForeignKey("sources.id", ondelete="CASCADE"), index=True)
    external_id: Mapped[str] = mapped_column(String(512))
    title: Mapped[str] = mapped_column(String(512))
    url: Mapped[str | None] = mapped_column(Text, nullable=True)
    mime: Mapped[str | None] = mapped_column(String(128), nullable=True)
    owner_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    sensitivity_flags: Mapped[list] = mapped_column(JSON, default=list)  # ['PII_EMAIL', 'FIN_CARD', ...]
    tags: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(32), default="pending")  # pending|indexed|error
    blocked: Mapped[bool] = mapped_column(Boolean, default=False)  # заблокирован ИБ при критичной утечке
    content_hash: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    duplicate_of: Mapped[str | None] = mapped_column(String(32), nullable=True)
    current_version: Mapped[int] = mapped_column(Integer, default=0)
    meta: Mapped[dict] = mapped_column(JSON, default=dict)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    indexed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True, nullable=True)
    purge_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deleted_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)

    versions: Mapped[list["DocumentVersion"]] = relationship(
        back_populates="document", cascade="all, delete-orphan", order_by="DocumentVersion.version"
    )


class DocumentVersion(Base):
    __tablename__ = "document_versions"
    __table_args__ = (UniqueConstraint("document_id", "version"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    document_id: Mapped[str] = mapped_column(ForeignKey("documents.id", ondelete="CASCADE"), index=True)
    version: Mapped[int] = mapped_column(Integer)
    content_hash: Mapped[str] = mapped_column(String(64))
    raw_content: Mapped[str] = mapped_column(Text)  # полный нормализованный текст; наружу — только через DLP
    chars: Mapped[int] = mapped_column(Integer, default=0)
    pages: Mapped[int | None] = mapped_column(Integer, nullable=True)
    meta: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    document: Mapped[Document] = relationship(back_populates="versions")


class Chunk(Base):
    __tablename__ = "chunks"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    document_id: Mapped[str] = mapped_column(ForeignKey("documents.id", ondelete="CASCADE"), index=True)
    version_id: Mapped[str] = mapped_column(ForeignKey("document_versions.id", ondelete="CASCADE"))
    source_id: Mapped[str] = mapped_column(String(32), index=True)
    position: Mapped[int] = mapped_column(Integer)
    section_path: Mapped[str] = mapped_column(Text, default="")
    page_number: Mapped[int | None] = mapped_column(Integer, nullable=True)  # 1-based страница PDF
    text: Mapped[str] = mapped_column(Text)  # исходный фрагмент — DLP на лету перед выдачей
    search_text: Mapped[str] = mapped_column(Text)  # очищенный текст для BM25 и эмбеддингов
    char_start: Mapped[int] = mapped_column(Integer, default=0)
    char_end: Mapped[int] = mapped_column(Integer, default=0)
    content_hash: Mapped[str] = mapped_column(String(64), index=True)
    embedding = mapped_column(EmbeddingType, nullable=True)
    embedding_model: Mapped[str | None] = mapped_column(String(96), index=True, nullable=True)

    if _PG:
        search_tsv = mapped_column(
            TSVECTOR,
            Computed("to_tsvector('russian'::regconfig, coalesce(section_path, '') || ' ' || search_text)",
                     persisted=True),
        )
        __table_args__ = (Index("ix_chunks_search_tsv", "search_tsv", postgresql_using="gin"),)


# ---------- Граф сущностей с provenance ----------

class Entity(Base):
    __tablename__ = "entities"
    __table_args__ = (UniqueConstraint("entity_type", "canonical_name"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    entity_type: Mapped[str] = mapped_column(String(32))  # issue|document_ref|abbreviation|component|repo|tag
    canonical_name: Mapped[str] = mapped_column(String(256), index=True)  # нормализованная форма для поиска
    display_name: Mapped[str] = mapped_column(String(256))
    alias_of: Mapped[str | None] = mapped_column(String(32), nullable=True)
    description: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class EntityMention(Base):
    __tablename__ = "entity_mentions"
    entity_id: Mapped[str] = mapped_column(ForeignKey("entities.id", ondelete="CASCADE"), primary_key=True)
    chunk_id: Mapped[str] = mapped_column(ForeignKey("chunks.id", ondelete="CASCADE"), primary_key=True)
    document_id: Mapped[str] = mapped_column(ForeignKey("documents.id", ondelete="CASCADE"), index=True)
    source_id: Mapped[str] = mapped_column(String(32))


class EntityEdge(Base):
    __tablename__ = "entity_edges"
    __table_args__ = (
        UniqueConstraint("from_entity_id", "to_entity_id", "relation_type", "document_id"),
        Index("ix_edges_from", "from_entity_id", "document_id"),
        Index("ix_edges_to", "to_entity_id", "document_id"),
    )
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    from_entity_id: Mapped[str] = mapped_column(ForeignKey("entities.id", ondelete="CASCADE"))
    to_entity_id: Mapped[str] = mapped_column(ForeignKey("entities.id", ondelete="CASCADE"))
    relation_type: Mapped[str] = mapped_column(String(32))  # CO_OCCURS | DEFINED_IN | LINKS_TO
    document_id: Mapped[str] = mapped_column(ForeignKey("documents.id", ondelete="CASCADE"))  # provenance для ACL
    source_id: Mapped[str] = mapped_column(String(32))
    weight: Mapped[float] = mapped_column(Float, default=1.0)


# ---------- Пользователи, роли, агенты ----------

principal_roles = Table(
    "principal_roles",
    Base.metadata,
    Column("principal_id", ForeignKey("principals.id", ondelete="CASCADE"), primary_key=True),
    Column("role_id", ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True),
)


class Principal(Base):
    __tablename__ = "principals"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    kind: Mapped[str] = mapped_column(String(16))  # user | agent
    display_name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    password_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    roles: Mapped[list["Role"]] = relationship(secondary=principal_roles, lazy="selectin")


class Role(Base):
    __tablename__ = "roles"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_system: Mapped[bool] = mapped_column(Boolean, default=False)
    admin_actions: Mapped[list] = mapped_column(JSON, default=list)


class ApiKey(Base):
    __tablename__ = "api_keys"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    principal_id: Mapped[str] = mapped_column(ForeignKey("principals.id", ondelete="CASCADE"))
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    prefix: Mapped[str] = mapped_column(String(16))
    label: Mapped[str | None] = mapped_column(String(128), nullable=True)
    # роли доступа, выданные администратором именно этому токену агента (скоуп токена)
    role_ids: Mapped[list] = mapped_column(JSON, default=list)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


# ---------- Политика доступа: двухуровневый ACL ----------

class AclRule(Base):
    __tablename__ = "acl_rules"
    __table_args__ = (
        Index("ix_acl_subject", "subject_type", "subject_id"),
        Index("ix_acl_resource", "resource_type", "resource_id"),
    )
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    subject_type: Mapped[str] = mapped_column(String(8))  # role | user
    subject_id: Mapped[str] = mapped_column(String(32))
    resource_type: Mapped[str] = mapped_column(String(16))  # source | document
    resource_id: Mapped[str] = mapped_column(String(32))
    actions: Mapped[list] = mapped_column(JSON, default=list)  # search | read | manage_acl | manage_flags
    effect: Mapped[str] = mapped_column(String(8), default="allow")  # allow | deny
    granted_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


# ---------- DLP ----------

class MaskingRule(Base):
    __tablename__ = "masking_rules"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(128))
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    flag_code: Mapped[str] = mapped_column(String(64), index=True)  # PII_EMAIL, FIN_CARD, SECRETS_JWT ...
    entity_type: Mapped[str] = mapped_column(String(64))
    pattern: Mapped[str] = mapped_column(Text)
    flags: Mapped[str] = mapped_column(String(8), default="")
    action: Mapped[str] = mapped_column(String(16))  # mask_tail|remove|label|hash|template
    action_param: Mapped[str | None] = mapped_column(String(256), nullable=True)
    scope: Mapped[str] = mapped_column(String(8), default="both")  # index (гигиена индекса) | output | both
    priority: Mapped[int] = mapped_column(Integer, default=50)
    exceptions: Mapped[list] = mapped_column(JSON, default=list)
    validator: Mapped[str | None] = mapped_column(String(32), nullable=True)  # luhn
    is_global_safety_net: Mapped[bool] = mapped_column(Boolean, default=True)
    severity_if_unflagged: Mapped[str] = mapped_column(String(8), default="orange")  # orange | red
    owner_doc_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)  # правило владельца
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    is_preset: Mapped[bool] = mapped_column(Boolean, default=False)
    created_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class FlagRequest(Base):
    __tablename__ = "flag_requests"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    document_id: Mapped[str] = mapped_column(ForeignKey("documents.id", ondelete="CASCADE"), index=True)
    requested_flag: Mapped[str] = mapped_column(String(64))
    reason: Mapped[str] = mapped_column(Text)
    alert_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    requested_by: Mapped[str] = mapped_column(String(128))
    assigned_to: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)  # владелец документа
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending|applied|rejected
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


# ---------- Мониторинг, аудит, Светофор ИБ ----------

class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    request_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    event_type: Mapped[str] = mapped_column(String(32), index=True)
    principal: Mapped[str | None] = mapped_column(String(128), nullable=True)
    agent: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    user: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    roles: Mapped[list] = mapped_column(JSON, default=list)
    client_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    action: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    document_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    decision: Mapped[str | None] = mapped_column(String(16), nullable=True)  # allow|partial_deny|deny
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    rule: Mapped[str | None] = mapped_column(String(256), nullable=True)
    status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    data: Mapped[dict] = mapped_column(JSON, default=dict)  # для api_request: spans_ms, strategy, top_score


class DocumentUsageEvent(Base):
    __tablename__ = "document_usage_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    request_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    document_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)  # мягкая ссылка
    title_snapshot: Mapped[str] = mapped_column(String(512))
    source_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    chunk_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    channel: Mapped[str] = mapped_column(String(16))  # bm25 | vector | graph | read
    rank_pos: Mapped[int] = mapped_column(Integer, default=0)
    score: Mapped[float] = mapped_column(Float, default=0.0)
    was_permitted: Mapped[bool] = mapped_column(Boolean, index=True)  # False → Denied Demand (только ИБ)
    user: Mapped[str | None] = mapped_column(String(128), nullable=True)
    agent: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)


class DlpEvent(Base):
    __tablename__ = "dlp_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    request_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    document_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    rule_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    rule_name: Mapped[str] = mapped_column(String(128))
    flag_code: Mapped[str] = mapped_column(String(64))
    stage: Mapped[str] = mapped_column(String(24))  # ingestion_scan | retrieval_output
    action_applied: Mapped[str] = mapped_column(String(16))
    location: Mapped[str] = mapped_column(String(24))  # chunk_text | document | query_log | answer | citation
    matches_count: Mapped[int] = mapped_column(Integer)  # исходные значения не сохраняются никогда
    was_doc_flagged: Mapped[bool] = mapped_column(Boolean)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)


class SecurityAlert(Base):
    __tablename__ = "security_alerts"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    severity: Mapped[str] = mapped_column(String(8), index=True)  # green | orange | red
    category: Mapped[str] = mapped_column(String(32), index=True)
    document_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    user: Mapped[str | None] = mapped_column(String(128), nullable=True)
    agent: Mapped[str | None] = mapped_column(String(128), nullable=True)
    request_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    summary: Mapped[str] = mapped_column(Text)
    details: Mapped[dict] = mapped_column(JSON, default=dict)  # строго без исходных значений
    status: Mapped[str] = mapped_column(String(16), default="open")  # open|flag_requested|resolved|dismissed
    dedup_key: Mapped[str | None] = mapped_column(String(256), index=True, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)


# ---------- Настройки платформы (из консоли администратора) ----------

class SystemSetting(Base):
    """Ключ → JSON, зашифрованный AES-GCM (например, LLM-провайдер и его ключ)."""
    __tablename__ = "system_settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value_enc: Mapped[bytes] = mapped_column(LargeBinary)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
