"""Файловый источник: каталог на диске (демо-данные/смонтированная папка) + загрузка через API."""
from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

from ...config import get_settings
from ..normalize import SUPPORTED_EXT
from .base import Connector, RawDocument


def resolve_dir(path: str) -> Path:
    base = Path(get_settings().demo_data_dir).resolve()
    target = (base / path).resolve()
    if base != target and base not in target.parents:
        raise ValueError("путь источника должен быть внутри DEMO_DATA_DIR")
    return target


class FilesConnector(Connector):
    type = "files"

    def check(self) -> dict:
        path = self.config.get("path")
        if not path:
            return {"ok": True, "detail": "источник только для загрузки файлов"}
        d = resolve_dir(path)
        if not d.is_dir():
            return {"ok": False, "detail": f"каталог не найден: {path}"}
        n = sum(1 for p in d.rglob("*") if p.suffix.lower() in SUPPORTED_EXT)
        return {"ok": True, "detail": f"найдено файлов: {n}"}

    def fetch(self) -> Iterator[RawDocument]:
        path = self.config.get("path")
        if not path:
            return
        root = resolve_dir(path)
        for p in sorted(root.rglob("*")):
            if not p.is_file() or p.suffix.lower() not in SUPPORTED_EXT:
                continue
            rel = p.relative_to(root).as_posix()
            yield RawDocument(
                external_id=f"file:{rel}",
                title=p.stem.replace("_", " ").replace("-", " "),
                content=p.read_bytes(),
                filename=p.name,
                url=f"file://{path}/{rel}",
                updated_at=datetime.fromtimestamp(os.path.getmtime(p), UTC),
                metadata={"origin": "dir", "path": rel},
            )
