"""GitHub: файлы репозитория (README, docs, ADR, код по расширениям) и, опционально, issues/PR."""
from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime

import httpx

from ..normalize import SUPPORTED_EXT
from .base import Connector, RawDocument

API = "https://api.github.com"
DEFAULT_EXT = [".md", ".markdown", ".txt", ".rst", ".adoc"]


class GitHubConnector(Connector):
    type = "github"

    def _client(self) -> httpx.Client:
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
                   "User-Agent": "rag-hub"}
        if self.secret:
            headers["Authorization"] = f"Bearer {self.secret}"
        return httpx.Client(base_url=API, headers=headers, timeout=30, follow_redirects=True)

    @property
    def repo(self) -> str:
        repo = (self.config.get("repo") or "").strip().removeprefix("https://github.com/").strip("/")
        if repo.count("/") != 1:
            raise ValueError("укажите репозиторий в формате owner/name")
        return repo

    def check(self) -> dict:
        with self._client() as c:
            r = c.get(f"/repos/{self.repo}")
            if r.status_code != 200:
                if r.status_code in (403, 429) and r.headers.get("x-ratelimit-remaining") == "0":
                    hint = ("лимит токена исчерпан, подождите до сброса" if self.secret else
                            "без токена GitHub даёт 60 запросов в час на IP — укажите токен GitHub в поле «Токен» "
                            "или GITHUB_TOKEN в .env")
                    return {"ok": False, "detail": f"GitHub: превышен лимит запросов API ({hint})"}
                try:
                    msg = r.json().get("message", "")
                except ValueError:
                    msg = r.text[:200]
                return {"ok": False, "detail": f"GitHub ответил {r.status_code}: {msg}"}
            info = r.json()
            return {"ok": True, "detail": f"{info['full_name']} ({'private' if info['private'] else 'public'}),"
                                          f" ветка {info['default_branch']}"}

    def fetch(self) -> Iterator[RawDocument]:
        exts = [e.lower() for e in (self.config.get("extensions") or DEFAULT_EXT) if e.lower() in SUPPORTED_EXT]
        prefixes = self.config.get("paths") or [""]
        max_files = int(self.config.get("max_files", 300))
        with self._client() as c:
            r = c.get(f"/repos/{self.repo}")
            r.raise_for_status()
            info = r.json()
            branch = self.config.get("branch") or info["default_branch"]
            classification = "confidential" if info.get("private") else None
            tree = c.get(f"/repos/{self.repo}/git/trees/{branch}", params={"recursive": "1"})
            tree.raise_for_status()
            count = 0
            for item in tree.json().get("tree", []):
                path = item["path"]
                if item["type"] != "blob" or item.get("size", 0) > 500_000:
                    continue
                if not any(path.lower().endswith(e) for e in exts):
                    continue
                if not any(path.startswith(p) for p in prefixes):
                    continue
                raw = c.get(f"/repos/{self.repo}/contents/{path}", params={"ref": branch},
                            headers={"Accept": "application/vnd.github.raw"})
                if raw.status_code != 200:
                    continue
                count += 1
                yield RawDocument(
                    external_id=f"file:{path}",
                    title=f"{self.repo}/{path}",
                    content=raw.content,
                    filename=path.rsplit("/", 1)[-1],
                    url=f"https://github.com/{self.repo}/blob/{branch}/{path}",
                    classification=classification,
                    metadata={"repo": self.repo, "path": path, "sha": item["sha"], "branch": branch},
                )
                if count >= max_files:
                    break
            if self.config.get("include_issues"):
                yield from self._issues(c, classification)

    def _issues(self, c: httpx.Client, classification: str | None) -> Iterator[RawDocument]:
        r = c.get(f"/repos/{self.repo}/issues", params={"state": "all", "per_page": 50})
        if r.status_code != 200:
            return
        for it in r.json():
            kind = "pull" if "pull_request" in it else "issue"
            labels = [lb["name"] for lb in it.get("labels", [])]
            body = f"# {it['title']}\n\nСтатус: {it['state']}\nМетки: {', '.join(labels)}\n\n{it.get('body') or ''}"
            yield RawDocument(
                external_id=f"{kind}:{it['number']}",
                title=f"{self.repo} #{it['number']}: {it['title']}",
                content=body,
                filename="issue.md",
                url=it["html_url"],
                classification=classification,
                updated_at=datetime.fromisoformat(it["updated_at"].replace("Z", "+00:00")),
                metadata={"repo": self.repo, "kind": kind, "labels": labels},
            )
