from app.masking.engine import MaskingEngine, RuleSpec, luhn_ok, try_rule
from app.masking.presets import PRESETS

ENGINE = MaskingEngine(PRESETS, secret="s")


def mask(text: str) -> str:
    return ENGINE.apply(text, "index").text


def test_spec_presets():
    assert mask("СНИЛС 112-233-445 95") == "СНИЛС ***-***-*** **"
    assert mask("ИНН 7712345678") == "ИНН **********"
    assert mask("тел +7 (495) 123-45-67.") == "тел +7 *** ***-**-**."
    assert mask("тел 8 916 555 12 34") == "тел +7 *** ***-**-**"
    assert mask("почта olga.smirnova@example-corp.ru") == "почта ***@***.***"


def test_card_mask_tail_and_luhn():
    assert mask("карта 4111 1111 1111 1111") == "карта **** **** **** 1111"
    assert luhn_ok("4111111111111111")
    # не проходит Луна → не карта (и не маскируется правилом карты)
    assert "1234 5678 9012 3456" in mask("заказ 1234 5678 9012 3456")


def test_secrets():
    out = mask("key sk-live-4f9a8b7c6d5e4f3a2b1c0d9e8f7a ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78")
    assert "sk-live" not in out and "ghp_" not in out and out.count("[API_KEY]") == 2
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZW1vIn0.ZGVtby1zaWduYXR1cmU"
    assert mask(f"token {jwt}") == "token [JWT]"
    assert mask("https://x.ru/a?id=7&token=abc123") == "https://x.ru/a?id=7&token=[TOKEN]"
    assert mask("пароль: Welcome2026!") == "пароль: [PASSWORD]"
    assert mask("db 10.20.30.40") == "db [IP]"
    pem = "-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----"
    assert mask(pem) == "[PRIVATE_KEY]"
    assert mask("паспорт 45 01 123456") == "паспорт [PASSPORT]"


def test_priority_resolves_overlap():
    # 12 цифр телефона без разделителей не должны съедаться правилом ИНН раньше телефона
    assert mask("звоните 89165551234") == "звоните +7 *** ***-**-**"


def test_actions_and_exceptions():
    rules = [
        RuleSpec(name="h", pattern=r"\bID-\d+\b", action="hash", entity_type="ID"),
        RuleSpec(name="r", pattern=r"SECRET", action="remove"),
        RuleSpec(name="e", pattern=r"[a-z]+@corp\.ru", action="label", exceptions=[r"^support@"]),
    ]
    eng = MaskingEngine(rules, secret="k")
    out = eng.apply("ID-42 SECRET x@corp.ru support@corp.ru", "output").text
    assert out.startswith("[ID#") and "SECRET" not in out
    assert "[SENSITIVE]" in out and "support@corp.ru" in out
    # hash детерминирован
    assert eng.apply("ID-42", "output").text == eng.apply("ID-42", "output").text


def test_scope_stages():
    eng = MaskingEngine([RuleSpec(name="o", pattern="abc", action="label", scope="output")])
    assert eng.apply("abc", "index").text == "abc"
    assert eng.apply("abc", "output").text == "[SENSITIVE]"


def test_hits_have_no_values():
    res = ENGINE.apply("mail a@b.ru", "index")
    assert res.hits and "a@b.ru" not in str([h.as_dict() for h in res.hits])


def test_tester_reports_errors_and_warnings():
    bad = try_rule(RuleSpec(name="t", pattern="([a-z", action="label"), "x")
    assert not bad["ok"] and bad["error"]
    greedy = try_rule(RuleSpec(name="t", pattern=r"\d.*", action="label"), "a 1 bcdefgh")
    assert any("Жадное" in w for w in greedy["warnings"])
    redos = try_rule(RuleSpec(name="t", pattern=r"(a+)+$", action="label"), "aaa")
    assert any("ReDoS" in w for w in redos["warnings"])
    ok = try_rule(RuleSpec(name="t", pattern=r"\b\d{3}\b", action="template", action_param="***"), "код 123 и 4567")
    assert ok["after"] == "код *** и 4567" and ok["matches"] == [{"start": 4, "end": 7}]
