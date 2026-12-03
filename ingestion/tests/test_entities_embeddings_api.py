"""Tests for entity extraction, secret scrubbing, embeddings, and FastAPI endpoints."""

from fastapi.testclient import TestClient

from app import embeddings
from app.entities import abbr_align, analyze_query, extract_entities_and_edges
from app.main import app
from app.schemas import ParsedChunk


def test_abbr_align_and_secret_scrubbing() -> None:
    assert abbr_align("Договор купли-продажи", "ДКП") == "Договор купли-продажи"
    assert abbr_align("Application Programming Interface", "API") == "Application Programming Interface"

    text = (
        "Договор купли-продажи (ДКП) описан в ADR-042 для сервиса billing-core в org/payments-repo #pci-dss. "
        "Секреты: карта 4276 5500 1234 5678, СНИЛС 123-456-789 01, ключ sk-proj-abcdefghijklmnop123456."
    )
    chunk = ParsedChunk(chunk_index=0, section_path="Main", content_text=text, search_text=text)
    ents, edges, tags = extract_entities_and_edges(text, [chunk])

    names = {e.canonical_name for e in ents}
    assert "ДКП" in names
    assert "ADR-042" in names
    assert "billing-core" in names
    assert "org/payments-repo" in names
    assert "pci-dss" in tags
    assert all("4276" not in n and "123-456" not in n and "sk-proj" not in n for n in names)
    assert any(e.relation_type == "CO_OCCURS" for e in edges)

    lemmas, terms = analyze_query("Расскажите про сертификатами billing-core и ДКП")
    assert "сертификат" in lemmas
    assert "billing-core" in terms


def test_fastapi_parse_embed_analyze_endpoints(monkeypatch) -> None:
    monkeypatch.setattr(
        embeddings,
        "embed_texts",
        lambda texts, purpose="passage": ([[0.1] * 384 for _ in texts], "local", "intfloat/multilingual-e5-small", 384),
    )

    client = TestClient(app)

    resp_parse = client.post(
        "/parse",
        files={"file": ("doc.md", b"# ADR-001\nService auth-gateway uses #rbac.", "text/markdown")},
        data={"chunk_size": "500", "chunk_overlap": "50", "max_tokens": "300", "secret_patterns": "[]"},
    )
    assert resp_parse.status_code == 200
    body = resp_parse.json()
    assert len(body["chunks"]) == 1
    assert any(e["canonical_name"] == "auth-gateway" for e in body["entities"])

    resp_embed = client.post("/embed", json={"texts": ["hello world"], "purpose": "query"})
    assert resp_embed.status_code == 200
    assert resp_embed.json()["dimensions"] == 384

    resp_q = client.post("/analyze-query", json={"query": "инцидентами auth-gateway"})
    assert resp_q.status_code == 200
    assert "auth-gateway" in resp_q.json()["terms"]
