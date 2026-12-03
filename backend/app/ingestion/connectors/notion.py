"""Notion (замена Confluence в рамках хакатона): страницы, доступные интеграции."""
from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime

import httpx

from .base import Connector, RawDocument

API = "https://api.notion.com/v1"
_PREFIX = {"heading_1": "# ", "heading_2": "## ", "heading_3": "### ", "bulleted_list_item": "- ",
           "numbered_list_item": "1. ", "to_do": "- [ ] ", "quote": "> ", "callout": "> "}


def _rich(items: list) -> str:
    out = []
    for t in items or []:
        text = t.get("plain_text", "")
        href = t.get("href")
        out.append(f"{text} ({href})" if href and href not in text else text)
    return "".join(out)


class NotionConnector(Connector):
    type = "notion"

    def _client(self) -> httpx.Client:
        if not self.secret:
            raise ValueError("нужен токен интеграции Notion")
        return httpx.Client(base_url=API, timeout=30, headers={
            "Authorization": f"Bearer {self.secret}", "Notion-Version": "2022-06-28"})

    def check(self) -> dict:
        with self._client() as c:
            r = c.post("/search", json={"filter": {"property": "object", "value": "page"}, "page_size": 5})
            if r.status_code != 200:
                return {"ok": False, "detail": f"Notion ответил {r.status_code}"}
            return {"ok": True, "detail": f"доступно страниц (первая выборка): {len(r.json().get('results', []))}"}

    def _pages(self, c: httpx.Client) -> Iterator[dict]:
        cursor = None
        while True:
            body = {"filter": {"property": "object", "value": "page"}, "page_size": 50}
            if cursor:
                body["start_cursor"] = cursor
            r = c.post("/search", json=body)
            r.raise_for_status()
            data = r.json()
            yield from data.get("results", [])
            if not data.get("has_more"):
                return
            cursor = data.get("next_cursor")

    def _blocks(self, c: httpx.Client, block_id: str, depth: int = 0) -> list[str]:
        lines: list[str] = []
        cursor = None
        while True:
            params = {"page_size": 100}
            if cursor:
                params["start_cursor"] = cursor
            r = c.get(f"/blocks/{block_id}/children", params=params)
            if r.status_code != 200:
                return lines
            data = r.json()
            for b in data.get("results", []):
                t = b.get("type")
                payload = b.get(t, {}) or {}
                if t == "table_row":
                    lines.append("| " + " | ".join(_rich(cell) for cell in payload.get("cells", [])) + " |")
                elif t == "code":
                    lines.append("```\n" + _rich(payload.get("rich_text")) + "\n```")
                elif t == "child_page":
                    lines.append(f"## {payload.get('title', '')}")
                elif "rich_text" in payload:
                    text = _rich(payload["rich_text"])
                    if text:
                        lines.append(("  " * depth) + _PREFIX.get(t, "") + text)
                if b.get("has_children") and depth < 3 and t != "child_page":
                    lines.extend(self._blocks(c, b["id"], depth + 1))
                if t in ("paragraph", "heading_1", "heading_2", "heading_3", "table"):
                    lines.append("")
            if not data.get("has_more"):
                return lines
            cursor = data.get("next_cursor")

    def fetch(self) -> Iterator[RawDocument]:
        with self._client() as c:
            for page in self._pages(c):
                title = ""
                for prop in (page.get("properties") or {}).values():
                    if prop.get("type") == "title":
                        title = _rich(prop.get("title"))
                text = "\n".join(self._blocks(c, page["id"]))
                yield RawDocument(
                    external_id=f"page:{page['id']}",
                    title=title or "Без названия",
                    content=f"# {title}\n\n{text}",
                    filename="page.md",
                    url=page.get("url"),
                    updated_at=datetime.fromisoformat(page["last_edited_time"].replace("Z", "+00:00")),
                    metadata={"notion_id": page["id"]},
                )
