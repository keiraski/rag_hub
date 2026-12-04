"""Кросс-энкодер: порог релевантности (нет подходящего среди разрешённых — пусто и нейтральный ответ, без
намёка на закрытые документы), итоговый порядок, фолбэк при сбое модели, в модель — только очищенный текст.
Сама модель подменяется: тесты не ходят в сеть и не зависят от onnxruntime."""
import pytest

from conftest import agent
from test_api import RAW_SECRETS

QUESTION = "Какая корневая причина падения БД заказов?"  # ответ — в Postmortem (инженерная документация)


class FakeReranker:
    """Логит +3 — фрагмент по теме (содержит одно из ключевых слов), иначе −8 (мимо)."""

    def __init__(self, keywords=("Postmortem",), fail=False):
        self.keywords, self.fail, self.seen = keywords, fail, []

    def score(self, query, passages):
        if self.fail:
            raise RuntimeError("onnxruntime упал")
        self.seen += passages
        return [3.0 if any(k in p for k in self.keywords) else -8.0 for p in passages]


@pytest.fixture
def reranker(monkeypatch):
    import app.retrieval.hybrid as hybrid

    def install(**kw):
        fake = FakeReranker(**kw)
        monkeypatch.setattr(hybrid, "get_reranker", lambda: fake)
        return fake

    return install


def post(client, path, user, body):
    r = client.post(path, json=body, headers=agent(user))
    assert r.status_code == 200, r.text
    return r.json()


def test_no_relevant_docs_among_allowed_gives_empty_and_neutral_answer(client, reranker):
    reranker()
    ivan = post(client, "/api/v1/retrieve", "ivan.petrov", {"query": QUESTION})
    assert ivan["results"] == [] and ivan["strategy"].endswith("+rerank")
    assert ivan["policy"]["decision"] != "deny"  # доступ к части документов есть — просто ничего по теме
    ans = post(client, "/api/v1/answer", "ivan.petrov", {"question": QUESTION})
    assert ans["status"] == "no_answer" and ans["citations"] == []
    assert "в доступных вам источниках нет ответа" in ans["answer"]
    assert "Postmortem" not in str(ans) and "закрыт" not in ans["answer"].lower()  # не раскрываем закрытое

    maria = post(client, "/api/v1/retrieve", "maria.ivanova", {"query": QUESTION})
    assert maria["results"] and all("Postmortem" in h["title"] for h in maria["results"])
    assert all(h["rerank_score"] == 3.0 for h in maria["results"])


def test_cross_encoder_sets_final_order(client, reranker):
    reranker(keywords=("Контакты",))  # «по теме» только раздел «Контакты» регламента отпусков
    r = post(client, "/api/v1/retrieve", "ivan.petrov", {"query": "Как оформить отпуск?", "top_k": 5})
    assert r["results"] and r["results"][0]["section_path"].endswith("Контакты")
    assert all(h["section_path"].endswith("Контакты") for h in r["results"])


def test_reranker_failure_falls_back_to_hybrid(client, reranker):
    reranker(fail=True)
    r = post(client, "/api/v1/retrieve", "ivan.petrov", {"query": "За сколько дней подавать заявку на отпуск?"})
    assert r["results"] and "+rerank" not in r["strategy"] and r["results"][0]["rerank_score"] is None


def test_channel_modes_are_not_reranked(client, reranker):
    reranker(keywords=())  # всё «мимо»: если бы порог применялся, выдача была бы пустой
    for mode in ("bm25", "vector"):
        r = post(client, "/api/v1/retrieve", "ivan.petrov", {"query": "отпуск", "strategy": mode})
        assert r["results"] and r["strategy"] == mode


def test_cross_encoder_sees_only_masked_text(client, reranker):
    fake = reranker(keywords=("SUP-1423",))
    r = post(client, "/api/v1/retrieve", "ivan.petrov", {"query": "Что произошло с данными клиента в тикете SUP-1423?"})
    assert r["results"] and fake.seen
    blob = "\n".join(fake.seen)
    for raw in RAW_SECRETS:
        assert raw not in blob, raw
