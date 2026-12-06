"""Factory for instantiating the configured AI provider."""

from __future__ import annotations

from src.ai.base import AIProviderError, BaseAIProvider
from src.ai.claude import ClaudeProvider
from src.ai.gemini import GeminiProvider
from src.ai.openai_compat import OpenAICompatibleProvider
from src.config import Config

ENV_VAR_HINTS = {
    "openai": "OPENAI_API_KEY",
    "gemini": "GEMINI_API_KEY",
    "claude": "ANTHROPIC_API_KEY",
    "deepseek": "DEEPSEEK_API_KEY",
    "openai_compatible": "OPENAI_COMPAT_API_KEY",
}


def create_ai_provider(config: Config) -> BaseAIProvider:
    """Create and validate the AI provider selected in config.yaml."""
    provider = config.ai.provider
    api_key = config.get_active_ai_api_key()

    if provider != "openai_compatible" and not api_key:
        env_var = ENV_VAR_HINTS.get(provider, "API_KEY")
        raise AIProviderError(
            f"Missing API key for AI provider '{provider}'. Set {env_var} in your .env file."
        )

    if provider in ("openai", "deepseek", "openai_compatible"):
        return OpenAICompatibleProvider(config.ai, api_key)
    if provider == "gemini":
        return GeminiProvider(config.ai, api_key)
    if provider == "claude":
        return ClaudeProvider(config.ai, api_key)

    raise AIProviderError(f"Unsupported AI provider: '{provider}'")
