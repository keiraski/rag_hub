from __future__ import annotations

from pydantic import BaseModel, Field


class SearchRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=2000)
    top_k: int = Field(6, ge=1, le=30)
    source_ids: list[str] | None = None
    strategy: str = Field("hybrid", pattern="^(hybrid|bm25|vector)$")


class SearchResult(BaseModel):
    chunk_id: str
    document_id: str
    source_id: str
    source_name: str
    title: str
    url: str | None
    heading: str | None
    text: str
    score: float = Field(..., description="Итоговая релевантность 0..1 (RRF + rerank)")
    bm25_score: float
    vector_similarity: float | None
    classification: str


class SearchResponse(BaseModel):
    request_id: str
    query: str = Field(..., description="Запрос после маскирования")
    strategy: str
    results: list[SearchResult]
    hidden_by_policy: int = Field(..., description="Сколько релевантных фрагментов скрыто политикой доступа")
    latency_ms: float


class AnswerRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=2000)
    top_k: int = Field(5, ge=1, le=12)
    source_ids: list[str] | None = None


class Citation(BaseModel):
    n: int
    document_id: str
    chunk_id: str
    title: str
    heading: str | None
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
    hidden_by_policy: int
    latency_ms: float


class FeedbackRequest(BaseModel):
    request_id: str
    useful: bool
    comment: str | None = Field(None, max_length=2000)


class SourceIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    type: str = Field(..., pattern="^(files|github|notion)$")
    config: dict = Field(default_factory=dict)
    secret: str | None = Field(None, description="Токен источника; наружу не отдаётся")
    default_classification: str = Field("internal", pattern="^(public|internal|confidential|secret)$")
    schedule: str | None = None
    sync_now: bool = True


class SourcePatch(BaseModel):
    name: str | None = None
    config: dict | None = None
    secret: str | None = None
    default_classification: str | None = Field(None, pattern="^(public|internal|confidential|secret)$")
    schedule: str | None = None


class SourceCheck(BaseModel):
    type: str = Field(..., pattern="^(files|github|notion)$")
    config: dict = Field(default_factory=dict)
    secret: str | None = None


class GrantIn(BaseModel):
    source_id: str | None = Field(None, description="None — все источники")
    actions: list[str] = Field(default_factory=lambda: ["search", "read", "answer"])
    max_classification: str = Field("internal", pattern="^(public|internal|confidential|secret)$")


class RoleIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    description: str | None = None
    admin_actions: list[str] = Field(default_factory=list)
    grants: list[GrantIn] = Field(default_factory=list)


class RolePatch(BaseModel):
    description: str | None = None
    admin_actions: list[str] | None = None


class PrincipalIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    kind: str = Field(..., pattern="^(user|agent)$")
    display_name: str | None = None
    roles: list[str] = Field(default_factory=list)
    password: str | None = Field(None, min_length=6, max_length=256, description="пароль входа в консоль (люди)")
    issue_key: bool = False


class PrincipalPatch(BaseModel):
    display_name: str | None = None
    roles: list[str] | None = None
    active: bool | None = None
    password: str | None = Field(None, min_length=6, max_length=256)


class AccessCellIn(BaseModel):
    role_id: str
    source_id: str
    level: str | None = Field(None, pattern="^(public|internal|confidential|secret)$",
                              description="потолок классификации; null — нет доступа")


class PolicyCheckIn(BaseModel):
    principal: str
    on_behalf_of: str | None = None
    source_id: str | None = None
    action: str = "read"
    classification: str | None = None


class RuleIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    description: str | None = None
    entity_type: str = Field("SENSITIVE", max_length=64)
    pattern: str = Field(..., min_length=1, max_length=2000)
    flags: str = Field("", pattern="^[imsx]*$")
    action: str = Field(..., pattern="^(mask_tail|remove|label|hash|template)$")
    action_param: str | None = None
    scope: str = Field("both", pattern="^(index|output|both)$")
    priority: int = Field(50, ge=0, le=1000)
    exceptions: list[str] = Field(default_factory=list)
    validator: str | None = Field(None, pattern="^(luhn)?$")
    enabled: bool = True


class RulePatch(BaseModel):
    description: str | None = None
    entity_type: str | None = None
    pattern: str | None = None
    flags: str | None = Field(None, pattern="^[imsx]*$")
    action: str | None = Field(None, pattern="^(mask_tail|remove|label|hash|template)$")
    action_param: str | None = None
    scope: str | None = Field(None, pattern="^(index|output|both)$")
    priority: int | None = Field(None, ge=0, le=1000)
    exceptions: list[str] | None = None
    validator: str | None = Field(None, pattern="^(luhn)?$")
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
