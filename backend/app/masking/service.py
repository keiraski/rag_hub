from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import MaskingRule
from .engine import MaskingEngine, RuleSpec


def rule_to_spec(r: MaskingRule) -> RuleSpec:
    return RuleSpec(
        id=r.id, name=r.name, pattern=r.pattern, action=r.action, entity_type=r.entity_type,
        action_param=r.action_param, scope=r.scope, priority=r.priority, flags=r.flags or "",
        exceptions=list(r.exceptions or []), validator=r.validator, enabled=r.enabled,
    )


def load_engine(db: Session) -> MaskingEngine:
    """Правила читаются на каждый запрос/синк: изменения применяются сразу, без рестарта."""
    s = get_settings()
    rules = [rule_to_spec(r) for r in db.scalars(select(MaskingRule).where(MaskingRule.enabled.is_(True)))]
    return MaskingEngine(rules, secret=s.hub_secret, timeout=s.regex_timeout_sec)
