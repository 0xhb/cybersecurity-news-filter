"""Configuration loading and validation using YAML + environment variables."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

import yaml
from dotenv import load_dotenv
from pydantic import BaseModel, Field, model_validator


class AppConfig(BaseModel):
    poll_interval_minutes: int = Field(default=30, ge=1)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    database_path: str = "data/cybernews.db"
    max_item_age_hours: int = Field(default=48, ge=1)
    http_timeout_seconds: float = Field(default=25.0, ge=1.0)


class AIConfig(BaseModel):
    provider: Literal["openai", "gemini", "claude", "deepseek", "openai_compatible"] = "gemini"
    model: str = "gemini-2.5-flash"
    batch_size: int = Field(default=8, ge=1, le=50)
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    timeout_seconds: float = Field(default=60.0, ge=5.0)
    max_retries: int = Field(default=3, ge=0, le=10)
    base_url: str | None = None

    @model_validator(mode="after")
    def validate_base_url(self) -> "AIConfig":
        if self.provider == "openai_compatible" and not self.base_url:
            raise ValueError("ai.base_url is required when ai.provider is 'openai_compatible'")
        return self


class FilteringConfig(BaseModel):
    min_importance: int = Field(default=7, ge=1, le=10)
    min_credibility: int = Field(default=7, ge=1, le=10)
    cve_cooldown_days: int = Field(default=7, ge=0)
    always_notify_cisa_kev: bool = True
    watchlist_min_importance: int = Field(default=5, ge=1, le=10)
    watchlist: list[str] = Field(default_factory=list)
    exclude_keywords: list[str] = Field(default_factory=list)


class CISAKEVConfig(BaseModel):
    enabled: bool = True
    lookback_days: int = Field(default=7, ge=1)


class NVDConfig(BaseModel):
    enabled: bool = True
    min_cvss: float = Field(default=8.0, ge=0.0, le=10.0)
    max_results: int = Field(default=50, ge=1, le=200)


class GHSAConfig(BaseModel):
    enabled: bool = True
    severities: list[Literal["critical", "high", "medium", "low"]] = Field(
        default_factory=lambda: ["critical", "high"]
    )
    max_results: int = Field(default=30, ge=1, le=100)


class RSSSourceConfig(BaseModel):
    name: str
    url: str
    credibility_tier: int = Field(default=2, ge=1, le=3)
    enabled: bool = True


class SourcesConfig(BaseModel):
    cisa_kev: CISAKEVConfig = Field(default_factory=CISAKEVConfig)
    nvd: NVDConfig = Field(default_factory=NVDConfig)
    ghsa: GHSAConfig = Field(default_factory=GHSAConfig)
    rss: list[RSSSourceConfig] = Field(default_factory=list)


class TelegramConfig(BaseModel):
    mode: Literal["immediate", "digest"] = "immediate"
    delay_between_messages_sec: float = Field(default=1.0, ge=0.0)
    disable_web_page_preview: bool = True


class SecretsConfig(BaseModel):
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    openai_api_key: str = ""
    gemini_api_key: str = ""
    anthropic_api_key: str = ""
    deepseek_api_key: str = ""
    openai_compat_api_key: str = ""
    nvd_api_key: str = ""
    github_token: str = ""


class Config(BaseModel):
    app: AppConfig = Field(default_factory=AppConfig)
    ai: AIConfig = Field(default_factory=AIConfig)
    filtering: FilteringConfig = Field(default_factory=FilteringConfig)
    sources: SourcesConfig = Field(default_factory=SourcesConfig)
    telegram: TelegramConfig = Field(default_factory=TelegramConfig)
    secrets: SecretsConfig = Field(default_factory=SecretsConfig)

    def get_active_ai_api_key(self) -> str:
        """Return the API key corresponding to the configured AI provider."""
        mapping = {
            "openai": self.secrets.openai_api_key,
            "gemini": self.secrets.gemini_api_key,
            "claude": self.secrets.anthropic_api_key,
            "deepseek": self.secrets.deepseek_api_key,
            "openai_compatible": self.secrets.openai_compat_api_key,
        }
        return mapping.get(self.ai.provider, "")


def load_config(
    config_path: str | Path = "config.yaml",
    env_path: str | Path | None = ".env",
) -> Config:
    """Load YAML configuration and merge secrets from environment variables."""
    if env_path is not None:
        env_file = Path(env_path)
        if env_file.exists():
            load_dotenv(env_file, override=False)

    cfg_file = Path(config_path)
    if not cfg_file.exists():
        raise FileNotFoundError(
            f"Configuration file not found: {cfg_file}. "
            "Copy config.example.yaml to config.yaml and customize it."
        )

    with cfg_file.open("r", encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}

    if not isinstance(raw, dict):
        raise ValueError(f"Configuration file {cfg_file} must contain a YAML mapping at the root.")

    secrets = SecretsConfig(
        telegram_bot_token=os.getenv("TELEGRAM_BOT_TOKEN", "").strip(),
        telegram_chat_id=os.getenv("TELEGRAM_CHAT_ID", "").strip(),
        openai_api_key=os.getenv("OPENAI_API_KEY", "").strip(),
        gemini_api_key=os.getenv("GEMINI_API_KEY", "").strip(),
        anthropic_api_key=os.getenv("ANTHROPIC_API_KEY", "").strip(),
        deepseek_api_key=os.getenv("DEEPSEEK_API_KEY", "").strip(),
        openai_compat_api_key=os.getenv("OPENAI_COMPAT_API_KEY", "").strip(),
        nvd_api_key=os.getenv("NVD_API_KEY", "").strip(),
        github_token=os.getenv("GITHUB_TOKEN", "").strip(),
    )

    raw["secrets"] = secrets.model_dump()
    return Config.model_validate(raw)


def save_config_yaml(config: Config, config_path: str | Path = "config.yaml") -> None:
    """Persist non-secret configuration sections back to config.yaml."""
    payload = config.model_dump(exclude={"secrets"})
    cfg_file = Path(config_path)
    cfg_file.parent.mkdir(parents=True, exist_ok=True)
    with cfg_file.open("w", encoding="utf-8") as f:
        yaml.safe_dump(payload, f, sort_keys=False, allow_unicode=True)
