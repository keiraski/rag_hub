import hashlib
import hmac
import secrets

from sqlalchemy.orm import Session

from .config import get_settings
from .models import ApiKey, Principal


def hash_key(raw: str) -> str:
    return hmac.new(get_settings().hub_secret.encode(), raw.encode(), hashlib.sha256).hexdigest()


def generate_key() -> str:
    return "rh_" + secrets.token_urlsafe(24)


def issue_api_key(db: Session, principal: Principal, raw: str | None = None) -> str:
    raw = raw or generate_key()
    db.add(ApiKey(principal_id=principal.id, key_hash=hash_key(raw), prefix=raw[:8]))
    db.commit()
    return raw
