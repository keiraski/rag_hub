"""Кросс-энкодер для rerank и порога релевантности: cross-encoder/mmarco-mMiniLMv2-L12-H384-v1 (Apache 2.0,
многоязычный, ONNX int8 ~120 МБ, CPU). Оценивает каждую пару «вопрос — фрагмент» целиком, поэтому, в отличие
от косинуса эмбеддингов, хорошо отделяет фрагменты «по теме» от просто похожих по словам или стилю.

Выход — логит: > 0 — уверенно по теме, −3 и ниже — мимо (порог RERANK_MIN_SCORE). Модель скачивается
один раз в MODELS_DIR; если она недоступна (офлайн, нет onnxruntime, RERANKER_PROVIDER=none), поиск работает
как раньше, без порога, и сообщает об этом в strategy."""
from __future__ import annotations

import logging
import os
import platform
import threading

from ..config import get_settings

log = logging.getLogger("raghub.rerank")


class RerankerUnavailable(RuntimeError):
    pass


class CrossEncoder:
    batch = 16
    # вопрос + фрагмент: 384 токена хватает на фрагмент чанкинга (~900 символов), а время — вдвое меньше, чем 512
    max_len = 384

    def __init__(self):
        s = get_settings()
        onnx = s.reranker_onnx_file or ("onnx/model_qint8_arm64.onnx" if platform.machine() in ("aarch64", "arm64")
                                        else "onnx/model_quint8_avx2.onnx")
        self.model_name = f"{s.reranker_model}:{onnx.rsplit('/', 1)[-1]}"
        try:
            import numpy as np
            import onnxruntime as ort
            from huggingface_hub import hf_hub_download
            from tokenizers import Tokenizer
        except ImportError as exc:
            raise RerankerUnavailable(f"реранкер недоступен: {exc}") from exc
        try:
            model_path = hf_hub_download(s.reranker_model, onnx, cache_dir=s.models_dir)
            tok_path = hf_hub_download(s.reranker_model, "tokenizer.json", cache_dir=s.models_dir)
        except Exception as exc:  # офлайн и модель ещё не скачана
            raise RerankerUnavailable(f"не удалось загрузить {s.reranker_model}: {exc}") from exc
        self.np = np
        self.tokenizer = Tokenizer.from_file(tok_path)
        self.tokenizer.enable_truncation(self.max_len)
        self.tokenizer.enable_padding(pad_id=1, pad_token="<pad>")
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = max(1, min(8, os.cpu_count() or 1))
        self.session = ort.InferenceSession(model_path, opts, providers=["CPUExecutionProvider"])
        self.inputs = {i.name for i in self.session.get_inputs()}

    def score(self, query: str, passages: list[str]) -> list[float]:
        np = self.np
        out: list[float] = []
        for i in range(0, len(passages), self.batch):
            enc = self.tokenizer.encode_batch([(query, p) for p in passages[i:i + self.batch]])
            feed = {"input_ids": np.array([e.ids for e in enc], dtype=np.int64),
                    "attention_mask": np.array([e.attention_mask for e in enc], dtype=np.int64)}
            if "token_type_ids" in self.inputs:
                feed["token_type_ids"] = np.array([e.type_ids for e in enc], dtype=np.int64)
            out.extend(float(x) for x in self.session.run(None, feed)[0][:, 0])
        return out


_lock = threading.Lock()
_model: CrossEncoder | None = None
_error: str | None = None


def get_reranker(load: bool = True) -> CrossEncoder | None:
    """Загруженный реранкер или None (выключен в настройках или недоступен)."""
    global _model, _error
    if get_settings().reranker_provider != "local":
        return None
    if _model is not None or not load:
        return _model
    with _lock:
        if _model is None and _error is None:
            try:
                _model = CrossEncoder()
                log.info("реранкер загружен: %s", _model.model_name)
            except RerankerUnavailable as exc:
                _error = str(exc)
                log.warning("%s", exc)
    return _model


def status() -> dict:
    s = get_settings()
    return {"provider": s.reranker_provider, "active": _model.model_name if _model else None,
            "min_score": s.rerank_min_score, "error": _error}
