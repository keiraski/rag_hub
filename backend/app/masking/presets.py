"""Стартовый набор правил DLP (приоритет: больше — применяется раньше).

Каждое правило привязано к флагу чувствительности (flag_code). Все пресеты — глобальная страховка:
маскируют даже без флага на документе, но тогда рождают событие 🟠/🔴 в «Светофоре угроз»."""
from .engine import RuleSpec

PRESETS: list[RuleSpec] = [
    RuleSpec(
        name="private_key", flag_code="SECRETS_PRIV_KEY", severity_if_unflagged="red", entity_type="PRIVATE_KEY", priority=100, action="label",
        action_param="[PRIVATE_KEY]",
        pattern=r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----",
    ),
    RuleSpec(
        name="jwt", flag_code="SECRETS_JWT", severity_if_unflagged="red", entity_type="JWT", priority=95, action="label", action_param="[JWT]",
        pattern=r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}",
    ),
    RuleSpec(
        name="api_key", flag_code="SECRETS_API_KEY", severity_if_unflagged="red", entity_type="API_KEY", priority=90, action="label", action_param="[API_KEY]",
        pattern=(r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{20,}"
                 r"|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})"),
    ),
    RuleSpec(
        name="url_token", flag_code="URL_TOKEN", severity_if_unflagged="red", entity_type="URL_TOKEN", priority=85, action="label", action_param="[TOKEN]",
        flags="i",
        pattern=r"[?&](?:access_token|token|api_?key|secret|sig|signature|password|auth)=(?P<value>[^&\s#]+)",
    ),
    RuleSpec(
        name="password", flag_code="SECRETS_PASSWORD", severity_if_unflagged="red", entity_type="PASSWORD", priority=84, action="label", action_param="[PASSWORD]",
        flags="i",
        pattern=r"(?:password|passwd|pwd|пароль)\s*[:=]\s*(?P<value>\S+)",
    ),
    RuleSpec(
        name="card_number", flag_code="FIN_CARD", severity_if_unflagged="red", entity_type="CARD_NUMBER", priority=80, action="mask_tail", action_param="4",
        validator="luhn",
        pattern=r"\b(?:\d{4}[ -]?){3}\d{4}(?:\d{3})?\b",
        description="Номер карты (13–19 цифр) с проверкой по алгоритму Луна",
    ),
    RuleSpec(
        name="email", flag_code="PII_EMAIL", severity_if_unflagged="orange", entity_type="EMAIL", priority=70, action="template", action_param="***@***.***",
        pattern=r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
    ),
    RuleSpec(
        name="phone_ru", flag_code="PII_PHONE", severity_if_unflagged="orange", entity_type="PHONE", priority=60, action="template", action_param="+7 *** ***-**-**",
        # Отличие от ТЗ: \b перед '+' не срабатывает, поэтому используем lookbehind; добавлен формат 8XXX
        pattern=r"(?<![\w+])(?:\+7|7|8)[ -]?\(?\d{3}\)?[ -]?\d{3}[ -]?\d{2}[ -]?\d{2}(?!\w)",
    ),
    RuleSpec(
        name="snils", flag_code="PII_SNILS", severity_if_unflagged="orange", entity_type="SNILS", priority=55, action="template", action_param="***-***-*** **",
        pattern=r"\b\d{3}-\d{3}-\d{3} \d{2}\b",
    ),
    RuleSpec(
        name="passport_ru", flag_code="PII_PASSPORT", severity_if_unflagged="orange", entity_type="PASSPORT", priority=52, action="label", action_param="[PASSPORT]",
        flags="i",
        pattern=r"паспорт\D{0,20}(?P<value>\d{2}\s?\d{2}\s?\d{6})",
    ),
    RuleSpec(
        name="inn", flag_code="PII_INN", severity_if_unflagged="orange", entity_type="INN", priority=50, action="template", action_param="**********",
        pattern=r"\b(\d{10}|\d{12})\b",
    ),
    RuleSpec(
        name="ipv4", flag_code="NET_IP", severity_if_unflagged="orange", entity_type="IP_ADDRESS", priority=40, action="label", action_param="[IP]",
        pattern=r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b",
    ),
]

FLAG_LABELS = {
    "PII_EMAIL": "E-mail", "PII_PHONE": "Телефон", "PII_SNILS": "СНИЛС", "PII_INN": "ИНН",
    "PII_PASSPORT": "Паспорт", "FIN_CARD": "Банковская карта", "SECRETS_JWT": "JWT-токен",
    "SECRETS_API_KEY": "API-ключ", "SECRETS_PRIV_KEY": "Приватный ключ", "SECRETS_PASSWORD": "Пароль",
    "URL_TOKEN": "Токен в URL", "NET_IP": "IP-адрес",
}
