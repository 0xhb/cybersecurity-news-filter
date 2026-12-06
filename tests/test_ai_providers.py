"""Tests for pluggable AI providers (OpenAI, DeepSeek, Gemini, Claude) and JSON parsing."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import httpx
import pytest

from src.ai.base import AIProviderError, build_system_prompt, parse_evaluation_response
from src.ai.claude import ClaudeProvider
from src.ai.factory import create_ai_provider
from src.ai.gemini import GeminiProvider
from src.ai.openai_compat import OpenAICompatibleProvider
from src.config import AIConfig, Config, FilteringConfig, SecretsConfig
from src.models import NewsItem


def _sample_item() -> NewsItem:
    return NewsItem(
        content_hash="hash_001",
        source_name="Krebs on Security",
        source_type="rss",
        source_credibility_tier=1,
        title="Active Exploitation of OpenSSL Zero-Day CVE-2026-9000",
        url="https://krebsonsecurity.com/2026/12/openssl",
        published_at=datetime.now(timezone.utc),
        raw_summary="Attackers are exploiting CVE-2026-9000 in the wild.",
        cve_ids=["CVE-2026-9000"],
    )


def _sample_result_json() -> str:
    return json.dumps(
        {
            "results": [
                {
                    "item_hash": "hash_001",
                    "importance_score": 10,
                    "credibility_score": 9,
                    "category": "zero_day",
                    "watchlist_matches": ["openssl"],
                    "summary": "An actively exploited OpenSSL zero-day allows remote compromise.",
                    "why_it_matters": "Patch OpenSSL across all internet-facing servers immediately.",
                    "should_notify": True,
                }
            ]
        }
    )


def test_parse_evaluation_response_handles_code_fences() -> None:
    fenced = f"```json\n{_sample_result_json()}\n```"
    results = parse_evaluation_response(fenced, ["hash_001"])
    assert len(results) == 1
    assert results[0].importance_score == 10
    assert results[0].category == "zero_day"
    assert results[0].watchlist_matches == ["openssl"]


def test_parse_evaluation_response_invalid_json_raises() -> None:
    with pytest.raises(AIProviderError):
        parse_evaluation_response("not json at all", ["hash_001"])


@pytest.mark.asyncio
async def test_openai_and_deepseek_provider() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        assert req.headers["authorization"] == "Bearer test-key"
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": _sample_result_json()}}]},
        )

    transport = httpx.MockTransport(handler)
    provider = OpenAICompatibleProvider(
        AIConfig(provider="deepseek", model="deepseek-chat", max_retries=0),
        api_key="test-key",
    )
    assert provider.base_url == "https://api.deepseek.com/v1"

    prompt = build_system_prompt(FilteringConfig(watchlist=["openssl"]))
    async with httpx.AsyncClient(transport=transport) as client:
        results = await provider.evaluate_batch([_sample_item()], prompt, client)

    assert len(results) == 1
    assert results[0].item_hash == "hash_001"


@pytest.mark.asyncio
async def test_gemini_provider() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        assert req.headers["x-goog-api-key"] == "gem-key"
        return httpx.Response(
            200,
            json={"candidates": [{"content": {"parts": [{"text": _sample_result_json()}]}}]},
        )

    transport = httpx.MockTransport(handler)
    provider = GeminiProvider(
        AIConfig(provider="gemini", model="gemini-2.5-flash", max_retries=0),
        api_key="gem-key",
    )
    prompt = build_system_prompt(FilteringConfig(watchlist=["openssl"]))
    async with httpx.AsyncClient(transport=transport) as client:
        results = await provider.evaluate_batch([_sample_item()], prompt, client)

    assert len(results) == 1
    assert results[0].credibility_score == 9


@pytest.mark.asyncio
async def test_claude_provider() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        assert req.headers["x-api-key"] == "claude-key"
        return httpx.Response(
            200,
            json={"content": [{"type": "text", "text": _sample_result_json()}]},
        )

    transport = httpx.MockTransport(handler)
    provider = ClaudeProvider(
        AIConfig(provider="claude", model="claude-3-5-haiku-latest", max_retries=0),
        api_key="claude-key",
    )
    prompt = build_system_prompt(FilteringConfig(watchlist=["openssl"]))
    async with httpx.AsyncClient(transport=transport) as client:
        results = await provider.evaluate_batch([_sample_item()], prompt, client)

    assert len(results) == 1
    assert results[0].should_notify is True


def test_factory_missing_key_raises() -> None:
    cfg = Config(ai=AIConfig(provider="openai", model="gpt-4o-mini"), secrets=SecretsConfig())
    with pytest.raises(AIProviderError, match="OPENAI_API_KEY"):
        create_ai_provider(cfg)


def test_compute_retry_delay_respects_429_hints() -> None:
    r_header = httpx.Response(429, headers={"Retry-After": "12"})
    assert OpenAICompatibleProvider._compute_retry_delay(r_header, 1) == 12.5

    r_body = httpx.Response(429, text='{"error":{"message":"Please try again in 32.2s."}}')
    assert OpenAICompatibleProvider._compute_retry_delay(r_body, 1) == pytest.approx(32.7)

    r_500 = httpx.Response(500, text="server error")
    assert OpenAICompatibleProvider._compute_retry_delay(r_500, 3) == 4.0
