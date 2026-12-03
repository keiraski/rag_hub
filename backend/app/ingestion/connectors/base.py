from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class RawDocument:
    external_id: str
    title: str
    content: bytes | str
    url: str | None = None
    filename: str | None = None
    mime: str | None = None
    classification: str | None = None  # None → классификация источника по умолчанию
    updated_at: datetime | None = None
    metadata: dict = field(default_factory=dict)


class Connector:
    """Коннектор выдаёт поток RawDocument. Идемпотентность и версии обеспечивает конвейер."""

    type: str = "base"
    # если True — документы источника, не пришедшие при полном синке, помечаются удалёнными
    full_snapshot: bool = True

    def __init__(self, config: dict, secret: str | None = None):
        self.config = config or {}
        self.secret = secret

    def check(self) -> dict:
        """Проверка соединения для мастера подключения."""
        return {"ok": True}

    def fetch(self) -> Iterator[RawDocument]:
        raise NotImplementedError
