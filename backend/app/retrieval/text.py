"""Токенизация и нормализация слов: русская морфология pymorphy3 (лемма), для латиницы — лёгкий стемминг.
Используется в BM25 (режим SQLite), hash-эмбеддингах и сопоставлении запроса с сущностями графа.
В PostgreSQL полнотекстовый поиск выполняет сама БД (словарь russian, Snowball)."""
from __future__ import annotations

import re
from functools import lru_cache

_WORD = re.compile(r"[0-9A-Za-zА-Яа-яЁё_]+")
_RU_SUFFIXES = sorted(
    ["ами", "ями", "ого", "его", "ому", "ему", "ыми", "ими", "иях", "ях", "ах", "ов", "ев", "ей", "ой",
     "ий", "ый", "ая", "яя", "ое", "ее", "ые", "ие", "ом", "ем", "ам", "ям", "ую", "юю", "ия", "ие",
     "ть", "ет", "ит", "ут", "ют", "ат", "ят", "ешь", "ишь", "ется", "ются", "ться", "ание", "ения",
     "а", "я", "о", "е", "ы", "и", "у", "ю", "ь"],
    key=len, reverse=True,
)
_EN_SUFFIXES = ["ing", "ed", "es", "s"]
STOP = {"и", "в", "во", "на", "с", "со", "по", "к", "ко", "о", "об", "от", "до", "из", "за", "для", "не",
        "что", "как", "это", "а", "но", "или", "ли", "же", "бы", "у", "мы", "вы", "он", "она", "они",
        "какой", "какая", "какие", "каким", "где", "когда", "кто", "чем", "ли", "есть", "быть",
        "the", "a", "an", "of", "to", "in", "on", "for", "and", "or", "is", "are"}


@lru_cache(maxsize=1)
def _morph():
    try:
        import pymorphy3

        return pymorphy3.MorphAnalyzer()
    except Exception:  # без словарей — грубый стемминг
        return None


def _stem(word: str) -> str:
    if len(word) <= 4:
        return word
    suffixes = _RU_SUFFIXES if re.search(r"[а-яё]", word) else _EN_SUFFIXES
    for suf in suffixes:
        if word.endswith(suf) and len(word) - len(suf) >= 4:
            return word[: -len(suf)]
    return word


@lru_cache(maxsize=200_000)
def lemma(word: str) -> str:
    word = word.lower().replace("ё", "е")
    if re.search(r"[а-я]", word):
        m = _morph()
        if m is not None:
            return m.parse(word)[0].normal_form.replace("ё", "е")
    return _stem(word)


def stem(word: str) -> str:  # совместимость
    return lemma(word)


def words(text: str) -> list[str]:
    return [m.group() for m in _WORD.finditer(text or "")]


def tokenize(text: str) -> list[str]:
    out = []
    for w in words(text):
        lw = w.lower().replace("ё", "е")
        if lw in STOP or len(lw) < 2:
            continue
        out.append(lemma(lw))
    return out
