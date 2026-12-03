"""Prometheus-метрики (эндпоинт /metrics)."""
from prometheus_client import Counter, Histogram

EVENTS = Counter("raghub_audit_events_total", "Audit events", ["event_type"])
POLICY = Counter("raghub_policy_decisions_total", "Policy decisions", ["decision"])
MASKING = Counter("raghub_masking_hits_total", "Masking rule hits", ["rule", "stage"])
REQUESTS = Counter("raghub_requests_total", "Agent API requests", ["action", "agent", "status"])
TOKENS = Counter("raghub_llm_tokens_total", "LLM tokens", ["model"])
LATENCY = Histogram("raghub_request_latency_seconds", "Agent API latency", ["action"])


def observe_event(ev) -> None:
    EVENTS.labels(ev.event_type).inc()
    if ev.event_type == "policy_decision" and ev.decision:
        POLICY.labels(ev.decision).inc()
    elif ev.event_type == "masking":
        for rule, count in (ev.data or {}).get("counts", {}).items():
            MASKING.labels(rule, (ev.data or {}).get("stage", "?")).inc(count)
    elif ev.event_type == "api_request":
        REQUESTS.labels(ev.action or "?", ev.agent or ev.principal or "?", ev.status or "?").inc()
        if ev.latency_ms is not None:
            LATENCY.labels(ev.action or "?").observe(ev.latency_ms / 1000)
    elif ev.event_type == "generation" and ev.tokens:
        TOKENS.labels((ev.data or {}).get("model", "?")).inc(ev.tokens)
