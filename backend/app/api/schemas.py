from __future__ import annotations

from pydantic import BaseModel, Field

FLAG_RE = "^[A-Z][A-Z0-9_]{1,63}$"

# ---------------- Контур для ИИ-агентов ----------------


class RetrieveRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=2000)
    top_k: int = Field(6, ge=1, le=30)
    source_ids: list[str] | None = None
    use_graph: bool = Field(True, description="Третий канал Tri-Hybrid поиска — граф сущностей")
    strategy: str = Field("hybrid", pattern="^(hybrid|bm25|vector)$")


SearchRequest = RetrieveRequest


class GraphLink(BaseModel):
    entity: str
    type: str


class RetrieveHit(BaseModel):
    chunk_id: str
    document_id: str
    source_id: str
    source_name: str
    title: str
    url: str | None
    section_path: str = Field(..., description="Путь по разделам документа: «Раздел > Подраздел»")
    heading: str | None = None
    page_number: int | None = Field(None, description="Номер страницы PDF (1-based)")
    version: int
    text: str = Field(..., description="Фрагмент после DLP-маскирования на лету")
    score: float = Field(..., description="Итоговая релевантность 0..1 (взвешенный RRF + кросс-энкодер)")
    rerank_score: float | None = Field(None, description="Логит кросс-энкодера: > 0 — уверенно по теме; ниже "
                                                         "RERANK_MIN_SCORE фрагмент не выдаётся. None — без реранкера")
    bm25_score: float
    vector_similarity: float | None
    graph_depth: int | None = Field(None, description="Расстояние в графе сущностей (0 — сущность из запроса)")
    ranks: dict = Field(default_factory=dict, description="Ранг в каждом канале: bm25 / vector / graph")
    channels: list[str]
    flags: list[str] = Field(default_factory=list, description="Флаги чувствительности документа")
    entities: list[GraphLink] = Field(default_factory=list, description="Сущности графа во фрагменте")


class PolicyInfo(BaseModel):
    decision: str = Field(..., description="allow | partial_deny | deny")
    allowed_documents: int
    rule: str
    reason: str


class RetrieveResponse(BaseModel):
    request_id: str
    query: str = Field(..., description="Запрос после маскирования")
    strategy: str = Field(..., description="tri_hybrid | hybrid | bm25_graph_fallback (+rerank, если применён "
                                           "кросс-энкодер) | bm25 | vector")
    fallback_reason: str | None = None
    policy: PolicyInfo
    results: list[RetrieveHit]
    dlp: dict = Field(default_factory=dict, description="Сработавшие правила маскирования: {правило: число}")
    spans_ms: dict = Field(default_factory=dict, description="Тайминги этапов: auth, rbac, embed, bm25, ...")
    latency_ms: float


SearchResponse = RetrieveResponse


class AnswerRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=2000)
    top_k: int = Field(5, ge=1, le=12)
    source_ids: list[str] | None = None
    use_graph: bool = True


class Citation(BaseModel):
    n: int
    document_id: str
    chunk_id: str
    title: str
    heading: str | None
    section_path: str | None = None
    page_number: int | None = None
    version: int | None = None
    url: str | None
    source: str
    score: float
    quote: str


class AnswerResponse(BaseModel):
    request_id: str
    question: str
    answer: str
    status: str = Field(..., description="answered | answered_without_citations | no_answer | denied | llm_error")
    citations: list[Citation]
    model: str | None
    usage: dict
    strategy: str | None = None
    policy: PolicyInfo | None = None
    spans_ms: dict = Field(default_factory=dict)
    latency_ms: float


class GraphExploreRequest(BaseModel):
    entity: str = Field(..., min_length=1, max_length=200)
    hops: int = Field(2, ge=1, le=2)


class FeedbackRequest(BaseModel):
    request_id: str
    useful: bool
    comment: str | None = Field(None, max_length=2000)


# ---------------- Источники и документы ----------------


class SourceIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    type: str = Field(..., pattern="^(files|github|notion)$")
    config: dict = Field(default_factory=dict)
    secret: str | None = Field(None, description="Токен источника; хранится зашифрованным, наружу не отдаётся")
    schedule: str | None = Field(None, description="hourly | daily | cron «m h * * *» | null — вручную")
    sync_now: bool = True


class SourcePatch(BaseModel):
    name: str | None = None
    config: dict | None = None
    secret: str | None = None
    schedule: str | None = None


class SourceCheck(BaseModel):
    type: str = Field(..., pattern="^(files|github|notion)$")
    config: dict = Field(default_factory=dict)
    secret: str | None = None


class FlagsPatch(BaseModel):
    flags: list[str] = Field(..., description="Полный набор флагов чувствительности документа")


class DocRuleIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    pattern: str = Field(..., min_length=1, max_length=2000)
    flags: str = Field("", pattern="^[imsx]*$")
    action: str = Field("label", pattern="^(mask_tail|remove|label|hash|template)$")
    action_param: str | None = None


# ---------------- Пользователи и политика ----------------


class RoleIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    description: str | None = None


class PrincipalIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    kind: str = Field(..., pattern="^(user|agent)$")
    display_name: str | None = None
    roles: list[str] = Field(default_factory=list)
    password: str | None = Field(None, min_length=6, max_length=256, description="пароль входа в консоль (люди)")
    issue_key: bool = False
    key_label: str | None = Field(None, max_length=128, description="подпись выпускаемого токена")
    key_roles: list[str] = Field(default_factory=list,
                                 description="роли доступа выпускаемого токена агента (скоуп токена)")


class ImportUrlIn(BaseModel):
    urls: list[str] = Field(..., min_length=1, max_length=20,
                            description="ссылки: Яндекс Диск (файл или папка), Google Диск / Документы, "
                                        "файл на GitHub, прямая ссылка на PDF/DOCX/MD/TXT/HTML или ZIP")
    flags: list[str] = Field(default_factory=list, description="флаги чувствительности: PII_EMAIL, FIN_CARD…")


class KeyIn(BaseModel):
    label: str | None = Field(None, max_length=128, description="подпись токена, например «бот поддержки»")
    roles: list[str] = Field(default_factory=list, description="роли доступа токена агента; пусто — агент "
                                                                   "работает только от имени пользователя")


class KeyPatch(BaseModel):
    label: str | None = Field(None, max_length=128)
    roles: list[str] | None = Field(None, description="новый набор ролей доступа токена")


class PrincipalPatch(BaseModel):
    display_name: str | None = None
    roles: list[str] | None = None
    active: bool | None = None
    password: str | None = Field(None, min_length=6, max_length=256)


class AclRuleIn(BaseModel):
    subject_type: str = Field(..., pattern="^(role|user)$")
    subject: str = Field(..., description="Имя роли или логин пользователя")
    resource_type: str = Field(..., pattern="^(source|document)$")
    resource_id: str
    actions: list[str] = Field(default_factory=lambda: ["search", "read"])
    effect: str = Field("allow", pattern="^(allow|deny)$")


class AclCellIn(BaseModel):
    subject_type: str = Field(..., pattern="^(role|user)$")
    subject: str
    source_id: str
    effect: str | None = Field(None, pattern="^(allow|deny)$", description="null — правило снимается")


class AclCheckIn(BaseModel):
    user: str | None = Field(None, description="пользователь; вместе с key_id — пересечение прав")
    key_id: str | None = Field(None, description="токен агента: проверка в пределах ролей токена")
    document_id: str | None = None
    source_id: str | None = None
    action: str = Field("read", pattern="^(search|read|manage_acl|manage_flags)$")


# ---------------- DLP ----------------


class RuleIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    description: str | None = None
    flag_code: str = Field(..., pattern=FLAG_RE)
    entity_type: str = Field("SENSITIVE", max_length=64)
    pattern: str = Field(..., min_length=1, max_length=2000)
    flags: str = Field("", pattern="^[imsx]*$")
    action: str = Field(..., pattern="^(mask_tail|remove|label|hash|template)$")
    action_param: str | None = None
    scope: str = Field("both", pattern="^(index|output|both)$")
    priority: int = Field(50, ge=0, le=1000)
    exceptions: list[str] = Field(default_factory=list)
    validator: str | None = Field(None, pattern="^(luhn)?$")
    is_global_safety_net: bool = True
    severity_if_unflagged: str = Field("orange", pattern="^(orange|red)$")
    enabled: bool = True


class RulePatch(BaseModel):
    description: str | None = None
    flag_code: str | None = Field(None, pattern=FLAG_RE)
    entity_type: str | None = None
    pattern: str | None = None
    flags: str | None = Field(None, pattern="^[imsx]*$")
    action: str | None = Field(None, pattern="^(mask_tail|remove|label|hash|template)$")
    action_param: str | None = None
    scope: str | None = Field(None, pattern="^(index|output|both)$")
    priority: int | None = Field(None, ge=0, le=1000)
    exceptions: list[str] | None = None
    validator: str | None = Field(None, pattern="^(luhn)?$")
    is_global_safety_net: bool | None = None
    severity_if_unflagged: str | None = Field(None, pattern="^(orange|red)$")
    enabled: bool | None = None


class RuleTestIn(BaseModel):
    pattern: str = Field(..., min_length=1, max_length=2000)
    flags: str = Field("", pattern="^[imsx]*$")
    action: str = Field("label", pattern="^(mask_tail|remove|label|hash|template)$")
    action_param: str | None = None
    entity_type: str = "SENSITIVE"
    exceptions: list[str] = Field(default_factory=list)
    validator: str | None = Field(None, pattern="^(luhn)?$")
    sample: str = Field(..., max_length=20000, description="Образец; не сохраняется и не логируется")


class PreviewIn(BaseModel):
    sample: str = Field(..., max_length=20000)
    stage: str = Field("output", pattern="^(index|output)$")


# ---------------- ИБ ----------------


class FlagRequestIn(BaseModel):
    document_id: str | None = None
    alert_id: str | None = None
    flag: str = Field(..., pattern=FLAG_RE)
    reason: str = Field(..., min_length=1, max_length=2000)


class FlagRequestPatch(BaseModel):
    status: str = Field(..., pattern="^(applied|rejected)$")


class AlertPatch(BaseModel):
    status: str = Field(..., pattern="^(open|resolved|dismissed)$")
