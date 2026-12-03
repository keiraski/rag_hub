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
    "GIGACHAT_AUTH_KEY": "",
    "GITHUB_TOKEN": "",
    "NOTION_TOKEN": "",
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
            # синхронно; синк GitHub без сети завершится статусом error — это не мешает тестам
            seed_demo(db, background=False)
        yield c


ADMIN = {"X-API-Key": "rh_admin_test"}
SECOPS = {"X-API-Key": "rh_demo_secops"}
OWNER = {"X-API-Key": "rh_demo_owner"}


def agent(user: str | None = None) -> dict:
    h = {"X-API-Key": "rh_demo_assistant"}
    if user:
        h["X-On-Behalf-Of"] = user
    return h
