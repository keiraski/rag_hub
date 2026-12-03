from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=(".env", "../.env"), extra="ignore")

    database_url: str = "sqlite:///./data/raghub.db"
    hub_secret: str = "dev-secret-change-me"
    # AES-256-GCM для конфигурации и токенов источников: base64 от 32 байт; пусто — ключ выводится из HUB_SECRET
    master_encryption_key: str = ""
    bootstrap_admin_key: str = "rh_admin_dev"
    bootstrap_admin_password: str = "admin123"  # пароль входа в веб-консоль для admin
    demo_password: str = "demo123"  # пароль демо-пользователей (только SEED_DEMO)
    session_ttl_hours: int = 12
    seed_demo: bool = True
    demo_sync_github: bool = True  # в тестах выключается: без обращения в сеть
    demo_data_dir: str = "../demo_data"
    cors_origins: str = "*"

    # LLM: gigachat | anthropic | none
    llm_provider: str = "none"
    anthropic_api_key: str = ""
    anthropic_model: str = "claude-opus-5-5"
    anthropic_effort: str = "medium"  # low | medium | high | xhigh | max
    anthropic_max_tokens: int = 16000
    anthropic_timeout: float = 120.0
    anthropic_fallbacks: bool = True
    gigachat_auth_key: str = ""
    gigachat_scope: str = "GIGACHAT_API_PERS"
    gigachat_model: str = "GigaChat"
    gigachat_auth_url: str = "https://ngw.devices.sberbank.ru:9443/api/v2/oauth"
    gigachat_api_url: str = "https://gigachat.devices.sberbank.ru/api/v1"
    gigachat_ca_bundle: str = ""
    gigachat_verify_ssl: bool = False
    gigachat_timeout: float = 60.0

    # Embeddings: gigachat (облако) | local (multilingual-e5-small на CPU) | hash (только тесты/разработка)
    embeddings_provider: str = "hash"
    gigachat_embeddings_model: str = "Embeddings"
    local_embedding_model: str = "intfloat/multilingual-e5-small"
    local_embedding_onnx_repo: str = "Xenova/multilingual-e5-small"
    models_dir: str = "./models"
    hash_embedding_dim: int = 512

    # Жизненный цикл
    soft_delete_retention_days: int = 30
    purge_hour: int = 3  # ночная очистка корзины (час по UTC)
    scheduler_enabled: bool = True
    # при несовпадении версии схемы: пересоздать БД (только демо-данные!) или остановиться
    allow_schema_reset: bool | None = None

    # Sources
    github_token: str = ""
    notion_token: str = ""

    # Pipeline / retrieval
    chunk_size: int = 900
    chunk_overlap: int = 150
    retrieval_candidates: int = 50
    rrf_k: int = 60
    min_vector_similarity: float = 0.55
    graph_max_hops: int = 2
    rrf_weights: str = "bm25=1.0,vector=1.0,graph=0.6"
    regex_timeout_sec: float = 0.5

    @property
    def is_postgres(self) -> bool:
        return self.database_url.startswith("postgresql")


@lru_cache
def get_settings() -> Settings:
    return Settings()
