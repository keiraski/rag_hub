from ...config import get_settings
from ...models import Source
from .base import Connector
from .files import FilesConnector
from .github import GitHubConnector
from .notion import NotionConnector

CONNECTOR_TYPES: dict[str, type[Connector]] = {
    "files": FilesConnector,
    "github": GitHubConnector,
    "notion": NotionConnector,
}


def default_secret(source_type: str) -> str | None:
    """Токен из .env (GITHUB_TOKEN / NOTION_TOKEN), если у источника свой не задан."""
    s = get_settings()
    return {"github": s.github_token, "notion": s.notion_token}.get(source_type) or None


def get_connector(source: Source) -> Connector:
    cls = CONNECTOR_TYPES.get(source.type)
    if cls is None:
        raise ValueError(f"неизвестный тип источника {source.type}")
    return cls(source.config or {}, source.secret or default_secret(source.type))
