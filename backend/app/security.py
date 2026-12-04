"""Ключи API (HMAC-хеш), пароли (PBKDF2) и сессионные токены веб-консоли (HMAC-подпись, без хранения)."""
import base64
import hashlib
import hmac
import secrets
import time

from sqlalchemy.orm import Session

from .config import get_settings
from .models import ApiKey, Principal

SESSION_PREFIX = "rhs_"
_PBKDF2_ITER = 200_000


def hash_key(raw: str) -> str:
    return hmac.new(get_settings().hub_secret.encode(), raw.encode(), hashlib.sha256).hexdigest()


def generate_key() -> str:
    return "rh_" + secrets.token_urlsafe(24)


def issue_api_key(db: Session, principal: Principal, raw: str | None = None, label: str | None = None,
                  role_ids: list[str] | None = None) -> str:
    raw = raw or generate_key()
    db.add(ApiKey(principal_id=principal.id, key_hash=hash_key(raw), prefix=raw[:8], label=label,
                  role_ids=list(role_ids or [])))
    db.commit()
    return raw


# ---------- пароли ----------

def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), _PBKDF2_ITER).hex()
    return f"pbkdf2_sha256${_PBKDF2_ITER}${salt}${digest}"


def verify_password(password: str, stored: str | None) -> bool:
    if not stored:
        return False
    try:
        _, iters, salt, digest = stored.split("$")
        calc = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), int(iters)).hex()
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(calc, digest)


# ---------- сессии ----------
# токен = rhs_<principal_id>.<exp>.<подпись>; подпись включает хеш пароля,
# поэтому смена пароля или удаление пользователя сразу аннулирует его сессии.

def _sign(principal: Principal, exp: int) -> str:
    msg = f"{principal.id}.{exp}.{principal.password_hash or ''}".encode()
    sig = hmac.new(get_settings().hub_secret.encode(), msg, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(sig).decode().rstrip("=")


def issue_session(principal: Principal) -> tuple[str, int]:
    exp = int(time.time()) + get_settings().session_ttl_hours * 3600
    return f"{SESSION_PREFIX}{principal.id}.{exp}.{_sign(principal, exp)}", exp


def session_principal_id(token: str) -> tuple[str, int] | None:
    """Разбор без проверки подписи (подпись проверяет verify_session после загрузки принципала)."""
    try:
        pid, exp, _ = token.removeprefix(SESSION_PREFIX).split(".")
        return pid, int(exp)
    except ValueError:
        return None


def verify_session(token: str, principal: Principal) -> bool:
    parsed = session_principal_id(token)
    if not parsed or parsed[1] < time.time():
        return False
    return hmac.compare_digest(token.rsplit(".", 1)[-1], _sign(principal, parsed[1]))
