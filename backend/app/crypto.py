"""AES-256-GCM для секретов источников (токены, пути, фильтры). Формат: b"v1" + nonce(12) + ciphertext."""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
from functools import lru_cache

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import get_settings

log = logging.getLogger("raghub.crypto")
_PREFIX = b"v1"


@lru_cache
def _key() -> bytes:
    s = get_settings()
    if s.master_encryption_key:
        key = base64.b64decode(s.master_encryption_key)
        if len(key) != 32:
            raise ValueError("MASTER_ENCRYPTION_KEY должен быть base64 от 32 байт")
        return key
    log.warning("MASTER_ENCRYPTION_KEY не задан — ключ шифрования выводится из HUB_SECRET")
    return hashlib.sha256(b"raghub-config-key:" + s.hub_secret.encode()).digest()


def encrypt_json(value: dict) -> bytes:
    nonce = os.urandom(12)
    data = json.dumps(value, ensure_ascii=False).encode()
    return _PREFIX + nonce + AESGCM(_key()).encrypt(nonce, data, _PREFIX)


def decrypt_json(blob: bytes | None) -> dict:
    if not blob:
        return {}
    blob = bytes(blob)
    if not blob.startswith(_PREFIX):
        raise ValueError("неизвестный формат зашифрованных данных")
    nonce, ct = blob[2:14], blob[14:]
    return json.loads(AESGCM(_key()).decrypt(nonce, ct, _PREFIX))
