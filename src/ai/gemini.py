"""Google Gemini REST API provider adapter."""

from __future__ import annotations

import httpx

from src.ai.base import AIProviderError, BaseAIProvider

GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"


class GeminiProvider(BaseAIProvider):
    """Adapter for the Google Gemini generateContent REST API."""

    @property
    def provider_name(self) -> str:
        return "gemini"

    async def _complete(
        self,
        system_prompt: str,
        user_content: str,
        client: httpx.AsyncClient,
    ) -> str:
        url = f"{GEMINI_API_BASE}/{self.config.model}:generateContent"
        headers = {
            "Content-Type": "application/json",
            "x-goog-api-key": self.api_key,
        }
        payload = {
            "system_instruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_content}]}],
            "generationConfig": {
                "temperature": self.config.temperature,
                "responseMimeType": "application/json",
            },
        }

        response = await client.post(
            url,
            headers=headers,
            json=payload,
            timeout=self.config.timeout_seconds,
        )
        response.raise_for_status()
        data = response.json()

        candidates = data.get("candidates") or []
        if not candidates:
            raise AIProviderError("Gemini returned no candidates")
        parts = candidates[0].get("content", {}).get("parts") or []
        text = "".join(str(p.get("text", "")) for p in parts)
        if not text:
            raise AIProviderError("Gemini returned empty response text")
        return text
