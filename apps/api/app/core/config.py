from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "高校知识库大模型安全平台"
    app_env: str = "development"
    api_host: str = "127.0.0.1"
    api_port: int = 8000
    web_origin: str = "http://localhost:5173"
    database_url: str = "postgresql+psycopg://postgres:postgres@localhost:5432/campus_ai_security"
    security_fail_closed: bool = False
    llm_guard_enabled: bool = False
    llm_guard_url: str = "http://127.0.0.1:8001/scan"
    llm_guard_timeout_seconds: float = 12.0
    presidio_enabled: bool = False
    clamav_enabled: bool = False
    clamav_host: str = "127.0.0.1"
    clamav_port: int = 3310
    clamav_timeout_seconds: float = 10.0
    yara_enabled: bool = False
    yara_rules_path: str = "rules/yara/file_security.yar"
    gateway_provider: str = "demo"
    gateway_base_url: str = "http://127.0.0.1:11434/v1"
    gateway_api_key: str = ""
    gateway_model: str = "qwen2.5:3b"
    gateway_timeout_seconds: float = 60.0
    auth_secret_key: str = "demo-only-change-this-secret-before-deployment"
    auth_token_minutes: int = 120
    gateway_rate_limit_per_minute: int = 20
    login_rate_limit_per_5_minutes: int = 100
    attack_auto_block_threshold: int = 3
    attack_block_minutes: int = 15
    rag_database_path: str = "data/rag.db"
    rag_model_name: str = "BAAI/bge-small-zh-v1.5"
    rag_model_cache: str = "models/fastembed"
    rag_upload_dir: str = "data/rag_uploads"
    rag_top_k: int = 5
    rag_ocr_enabled: bool = True
    rag_trusted_sources_path: str = "config/trusted_rag_sources.json"


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
