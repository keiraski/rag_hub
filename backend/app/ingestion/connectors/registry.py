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


def get_connector(source: Source) -> Connector:
    cls = CONNECTOR_TYPES.get(source.type)
    if cls is None:
        raise ValueError(f"неизвестный тип источника {source.type}")
    s = get_settings()
    secret = source.secret or {"github": s.github_token, "notion": s.notion_token}.get(source.type) or None
    return cls(source.config or {}, secret)
