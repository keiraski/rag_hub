from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=(".env", "../.env"), extra="ignore")

    database_url: str = "sqlite:///./data/raghub.db"
    hub_secret: str = "dev-secret-change-me"
    bootstrap_admin_key: str = "rh_admin_dev"
    bootstrap_admin_password: str = "admin123"  # пароль входа в веб-консоль для admin
    demo_password: str = "demo123"  # пароль демо-пользователей (только SEED_DEMO)
    session_ttl_hours: int = 12
    seed_demo: bool = True
    demo_data_dir: str = "../demo_data"
    cors_origins: str = "*"

    # LLM
    llm_provider: str = "none"  # gigachat | none
    gigachat_auth_key: str = ""
    gigachat_scope: str = "GIGACHAT_API_PERS"
    gigachat_model: str = "GigaChat"
    gigachat_auth_url: str = "https://ngw.devices.sberbank.ru:9443/api/v2/oauth"
    gigachat_api_url: str = "https://gigachat.devices.sberbank.ru/api/v1"
    gigachat_ca_bundle: str = ""
    gigachat_verify_ssl: bool = False
    gigachat_timeout: float = 60.0

    # Embeddings
    embeddings_provider: str = "hash"  # gigachat | hash
    gigachat_embeddings_model: str = "Embeddings"
    hash_embedding_dim: int = 512

    # Sources
    github_token: str = ""
    notion_token: str = ""

    # Pipeline / retrieval
    chunk_size: int = 900
    chunk_overlap: int = 150
    retrieval_candidates: int = 50
    rrf_k: int = 60
    min_vector_similarity: float = 0.55
    regex_timeout_sec: float = 0.5

    @property
    def is_postgres(self) -> bool:
        return self.database_url.startswith("postgresql")


@lru_cache
def get_settings() -> Settings:
    return Settings()
