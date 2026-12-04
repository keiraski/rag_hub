import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_tmp = tempfile.mkdtemp(prefix="raghub-test-")
os.environ.update({
    "DATABASE_URL": f"sqlite:///{_tmp}/test.db",
    "LLM_PROVIDER": "none",
    "EMBEDDINGS_PROVIDER": "hash",
    "SEED_DEMO": "false",
    "DEMO_DATA_DIR": str(ROOT / "demo_data"),
    "HUB_SECRET": "test-secret",
    "BOOTSTRAP_ADMIN_KEY": "rh_admin_test",
    "ANTHROPIC_API_KEY": "",
    "GITHUB_TOKEN": "",
    "NOTION_TOKEN": "",
    "SCHEDULER_ENABLED": "false",
    "DEMO_SYNC_GITHUB": "false",
})
sys.path.insert(0, str(ROOT / "backend"))

import pytest  # noqa: E402


@pytest.fixture(scope="session")
def client():
    from fastapi.testclient import TestClient

    from app.db import SessionLocal
    from app.main import app
    from app.seed import seed_demo

    with TestClient(app) as c:
        with SessionLocal() as db:
            seed_demo(db, background=False)  # синхронно, без сети (GitHub не синхронизируется)
        yield c


ADMIN = {"X-API-Key": "rh_admin_test"}
SECOPS = {"X-API-Key": "rh_demo_secops"}
OWNER = {"X-API-Key": "rh_demo_owner"}


def agent(user: str | None = None, header: str = "X-On-Behalf-Of") -> dict:
    h = {"X-API-Key": "rh_demo_assistant"}
    if user:
        h[header] = user
    return h


def ids(client, headers=ADMIN) -> dict[str, str]:
    return {s["name"]: s["id"] for s in client.get("/api/v1/admin/sources", headers=headers).json()}


def doc_id(client, title_part: str, headers=ADMIN) -> str:
    items = client.get("/api/v1/admin/documents", headers=headers).json()["items"]
    return next(d["id"] for d in items if title_part in d["title"])
