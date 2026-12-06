"""Anthropic Claude Messages API provider adapter."""

from __future__ import annotations

import httpx

from src.ai.base import AIProviderError, BaseAIProvider

ANTHROPIC_API_URL = "https://api.anthropic.com/v1/messages"
ANTHROPIC_VERSION = "2023-06-01"


class ClaudeProvider(BaseAIProvider):
    """Adapter for the Anthropic Claude Messages REST API."""

    @property
    def provider_name(self) -> str:
        return "claude"

    async def _complete(
        self,
        system_prompt: str,
        user_content: str,
        client: httpx.AsyncClient,
    ) -> str:
        headers = {
            "Content-Type": "application/json",
            "x-api-key": self.api_key,
            "anthropic-version": ANTHROPIC_VERSION,
        }
        payload = {
            "model": self.config.model,
            "max_tokens": 4096,
            "temperature": self.config.temperature,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_content}],
        }

        response = await client.post(
            ANTHROPIC_API_URL,
            headers=headers,
            json=payload,
            timeout=self.config.timeout_seconds,
        )
        response.raise_for_status()
        data = response.json()

        blocks = data.get("content") or []
        text = "".join(
            str(block.get("text", ""))
            for block in blocks
            if isinstance(block, dict) and block.get("type") == "text"
        )
        if not text:
            raise AIProviderError("Claude returned empty response content")
        return text
