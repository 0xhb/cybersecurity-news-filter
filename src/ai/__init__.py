"""Pluggable AI provider adapters for news evaluation and filtering."""

from src.ai.base import (
    AIProviderError,
    BaseAIProvider,
    build_system_prompt,
    build_user_payload,
    parse_evaluation_response,
)
from src.ai.claude import ClaudeProvider
from src.ai.factory import create_ai_provider
from src.ai.gemini import GeminiProvider
from src.ai.openai_compat import OpenAICompatibleProvider

__all__ = [
    "AIProviderError",
    "BaseAIProvider",
    "ClaudeProvider",
    "GeminiProvider",
    "OpenAICompatibleProvider",
    "build_system_prompt",
    "build_user_payload",
    "create_ai_provider",
    "parse_evaluation_response",
]
