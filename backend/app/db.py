import logging
import os
import threading
from collections.abc import Iterator

from sqlalchemy import create_engine, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from .config import get_settings

settings = get_settings()

_connect_args = {}
if settings.database_url.startswith("sqlite"):
    _connect_args = {"check_same_thread": False}
    db_path = settings.database_url.removeprefix("sqlite:///")
    if db_path and db_path != ":memory:":
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)

engine = create_engine(settings.database_url, pool_pre_ping=True, connect_args=_connect_args)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


def get_db() -> Iterator[Session]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


log = logging.getLogger("raghub.db")


def init_db() -> None:
    """Создаёт схему; при устаревшей версии схемы пересоздаёт БД (только если это разрешено — демо)."""
    from sqlalchemy import MetaData, inspect

    from . import models

    if settings.is_postgres:
        with engine.begin() as conn:
            conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
    tables = set(inspect(engine).get_table_names())
    current = None
    if "schema_meta" in tables:
        with engine.connect() as conn:
            current = conn.execute(text("SELECT value FROM schema_meta WHERE key = 'version'")).scalar()
    if tables and current != models.SCHEMA_VERSION:
        allow = settings.allow_schema_reset if settings.allow_schema_reset is not None else settings.seed_demo
        if not allow:
            raise RuntimeError(f"Схема БД устарела ({current} → {models.SCHEMA_VERSION}). "
                               "Пересоздайте БД (make reset) или задайте ALLOW_SCHEMA_RESET=true.")
        log.warning("Схема БД %s устарела — пересоздаю (демо-режим, данные будут засеяны заново)", current)
        old = MetaData()
        old.reflect(engine)
        old.drop_all(engine)
    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        if db.get(models.SchemaMeta, "version") is None:
            db.add(models.SchemaMeta(key="version", value=models.SCHEMA_VERSION))
            db.commit()


_hnsw_ready: set[str] = set()
_hnsw_lock = threading.Lock()


def ensure_vector_index(model: str, dim: int) -> None:
    """HNSW по косинусу — частичный индекс на модель эмбеддингов (столбец без фиксированной размерности).

    Синки источников идут параллельно, а CREATE INDEX IF NOT EXISTS в PostgreSQL не защищён от гонки
    (второй вызов падает с UniqueViolation на pg_class), поэтому создание сериализуется: блокировка в процессе
    и advisory-lock в БД (на случай нескольких процессов API)."""
    if not settings.is_postgres or model in _hnsw_ready:
        return
    import hashlib

    name = "ix_chunks_hnsw_" + hashlib.sha1(model.encode()).hexdigest()[:10]
    with _hnsw_lock:
        if model in _hnsw_ready:
            return
        with engine.begin() as conn:
            conn.execute(text("SELECT pg_advisory_xact_lock(hashtext(:name))"), {"name": name})
            conn.execute(text(
                f"CREATE INDEX IF NOT EXISTS {name} ON chunks USING hnsw ((embedding::vector({int(dim)})) "
                f"vector_cosine_ops) WHERE embedding_model = '{model.replace(chr(39), '')}'"
            ))
        _hnsw_ready.add(model)
