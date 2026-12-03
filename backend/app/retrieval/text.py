"""Токенизация и лёгкий стемминг для русского/английского (для BM25 и hash-эмбеддингов)."""
import re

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
        "the", "a", "an", "of", "to", "in", "on", "for", "and", "or", "is", "are"}


def stem(word: str) -> str:
    if len(word) <= 4:
        return word
    suffixes = _RU_SUFFIXES if re.search(r"[а-яё]", word) else _EN_SUFFIXES
    for suf in suffixes:
        if word.endswith(suf) and len(word) - len(suf) >= 4:
            return word[: -len(suf)]
    return word


def tokenize(text: str) -> list[str]:
    return [stem(w) for w in (m.group().lower().replace("ё", "е") for m in _WORD.finditer(text or ""))
            if w not in STOP and len(w) > 1]
