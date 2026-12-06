"""OpenAI-compatible AI provider adapter (OpenAI, DeepSeek, Ollama, OpenRouter, etc.)."""

from __future__ import annotations

import httpx

from src.ai.base import AIProviderError, BaseAIProvider
from src.config import AIConfig

DEFAULT_BASE_URLS = {
    "openai": "https://api.openai.com/v1",
    "deepseek": "https://api.deepseek.com/v1",
}


class OpenAICompatibleProvider(BaseAIProvider):
    """Adapter for OpenAI, DeepSeek, and any OpenAI-compatible Chat Completions endpoint."""

    def __init__(self, ai_config: AIConfig, api_key: str) -> None:
        super().__init__(ai_config, api_key)
        base = ai_config.base_url or DEFAULT_BASE_URLS.get(ai_config.provider, "")
        if not base:
            raise AIProviderError(f"No base_url configured for provider '{ai_config.provider}'")
        self.base_url = base.rstrip("/")

    @property
    def provider_name(self) -> str:
        return self.config.provider

    async def _complete(
        self,
        system_prompt: str,
        user_content: str,
        client: httpx.AsyncClient,
    ) -> str:
        url = f"{self.base_url}/chat/completions"
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        payload = {
            "model": self.config.model,
            "temperature": self.config.temperature,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_content},
            ],
        }

        response = await client.post(
            url,
            headers=headers,
            json=payload,
            timeout=self.config.timeout_seconds,
        )
        response.raise_for_status()
        data = response.json()

        choices = data.get("choices") or []
        if not choices:
            raise AIProviderError(f"{self.provider_name} returned empty choices")
        content = choices[0].get("message", {}).get("content", "")
        if not content:
            raise AIProviderError(f"{self.provider_name} returned empty message content")
        return str(content)
