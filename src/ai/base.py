"""Base AI provider interface, prompt builder, and structured JSON parser."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from abc import ABC, abstractmethod
from typing import Any

import httpx

from src.config import AIConfig, FilteringConfig
from src.models import EvaluationResult, NewsItem

logger = logging.getLogger(__name__)

CODE_FENCE_PATTERN = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)
RETRY_IN_SECONDS_PATTERN = re.compile(r"try again in\s+(\d+(?:\.\d+)?)s", re.IGNORECASE)


class AIProviderError(RuntimeError):
    """Raised when an AI provider call fails or returns unparseable output."""


def build_system_prompt(filtering: FilteringConfig) -> str:
    """Construct the system prompt instructing the LLM how to score and summarize news."""
    watchlist_str = ", ".join(filtering.watchlist) if filtering.watchlist else "(none configured)"
    return (
        "You are a senior cybersecurity threat intelligence analyst filtering news, advisories, "
        "and CVEs for a busy security practitioner.\n\n"
        "For EACH input item, evaluate:\n"
        "1. importance_score (integer 1-10):\n"
        "   - 9-10: Actively exploited zero-day, CISA KEV addition, widespread unauthenticated RCE/auth bypass, "
        "or major supply-chain/critical-infrastructure breach.\n"
        "   - 7-8: High-impact CVE (CVSS >= 8) in WIDELY DEPLOYED software/infrastructure "
        "(OS, browsers, firewalls, VPNs, cloud, databases, popular runtimes/frameworks), "
        "significant ransomware/APT campaign, or important security advisory requiring action.\n"
        "   - 4-6: Vulnerability in niche/obscure software (even with high CVSS) unless it is actively exploited "
        "or matches the user's watchlist; general industry news, policy updates, or routine patches.\n"
        "   - 1-3: Marketing fluff, clickbait, opinion pieces, minor bugs, or irrelevant content.\n"
        "2. credibility_score (integer 1-10):\n"
        "   - 9-10: Tier 1 authoritative source (CISA, NVD, GitHub Advisories, vendor advisory, Krebs, SANS) "
        "with concrete technical details.\n"
        "   - 7-8: Tier 2 reputable security journalism citing verifiable advisories, CVEs, or researchers.\n"
        "   - 4-6: Secondary reporting with limited technical verification.\n"
        "   - 1-3: Unverified rumor, sensationalist clickbait, or promotional content.\n"
        "3. category: one of 'zero_day', 'cve', 'breach', 'malware', 'advisory', 'industry', 'noise'.\n"
        f"4. watchlist_matches: subset of the user's watchlist [{watchlist_str}] relevant to this item "
        "(empty list if none match).\n"
        "5. summary: 2-3 concise, factual sentences stating what happened and what products/versions are affected.\n"
        "6. why_it_matters: 1 direct sentence explaining practical risk or recommended action.\n"
        "7. should_notify: boolean recommendation (true if high-signal and actionable).\n\n"
        "CRITICAL OUTPUT FORMAT:\n"
        "Respond ONLY with a valid JSON object matching this exact schema (no markdown, no extra commentary):\n"
        "{\n"
        '  "results": [\n'
        "    {\n"
        '      "item_hash": "<exact item_hash from input>",\n'
        '      "importance_score": 8,\n'
        '      "credibility_score": 9,\n'
        '      "category": "cve",\n'
        '      "watchlist_matches": ["nginx"],\n'
        '      "summary": "...",\n'
        '      "why_it_matters": "...",\n'
        '      "should_notify": true\n'
        "    }\n"
        "  ]\n"
        "}\n"
        "Return one result object for EVERY input item, preserving its exact item_hash."
    )


def build_user_payload(items: list[NewsItem]) -> str:
    """Serialize a batch of NewsItems into compact JSON for LLM evaluation."""
    compact = [
        {
            "item_hash": item.content_hash,
            "source_name": item.source_name,
            "source_type": item.source_type,
            "source_credibility_tier": item.source_credibility_tier,
            "title": item.title,
            "cve_ids": item.cve_ids,
            "summary": item.raw_summary[:600],
        }
        for item in items
    ]
    return json.dumps({"items": compact}, ensure_ascii=False)


def parse_evaluation_response(
    raw_text: str,
    expected_hashes: list[str],
) -> list[EvaluationResult]:
    """Parse and validate structured EvaluationResult objects from raw LLM text."""
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = CODE_FENCE_PATTERN.sub("", cleaned).strip()

    try:
        data = json.loads(cleaned)
    except json.JSONDecodeError:
        # Attempt to salvage the outermost JSON object if the model added prose around it
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start == -1 or end == -1 or end <= start:
            raise AIProviderError(f"AI response is not valid JSON: {raw_text[:300]}")
        try:
            data = json.loads(cleaned[start : end + 1])
        except json.JSONDecodeError as exc:
            raise AIProviderError(f"Failed to parse AI JSON payload: {exc}") from exc

    if isinstance(data, list):
        records = data
    elif isinstance(data, dict) and isinstance(data.get("results"), list):
        records = data["results"]
    else:
        raise AIProviderError(f"Unexpected AI JSON structure: keys={list(data) if isinstance(data, dict) else type(data)}")

    expected_set = set(expected_hashes)
    parsed: list[EvaluationResult] = []
    for rec in records:
        if not isinstance(rec, dict):
            continue
        item_hash = str(rec.get("item_hash", "")).strip()
        if item_hash not in expected_set:
            logger.warning("Skipping AI result with unrecognized item_hash: %s", item_hash)
            continue
        try:
            parsed.append(EvaluationResult.model_validate(rec))
        except Exception as exc:
            logger.warning("Skipping invalid AI evaluation record for %s: %s", item_hash, exc)

    return parsed


class BaseAIProvider(ABC):
    """Abstract base class for pluggable AI providers."""

    def __init__(self, ai_config: AIConfig, api_key: str) -> None:
        self.config = ai_config
        self.api_key = api_key

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Canonical provider identifier."""

    @abstractmethod
    async def _complete(
        self,
        system_prompt: str,
        user_content: str,
        client: httpx.AsyncClient,
    ) -> str:
        """Execute one chat/generation completion and return the raw text content."""

    async def evaluate_batch(
        self,
        items: list[NewsItem],
        system_prompt: str,
        client: httpx.AsyncClient,
    ) -> list[EvaluationResult]:
        """Evaluate a batch of NewsItems and return parsed EvaluationResults."""
        if not items:
            return []
        user_payload = build_user_payload(items)
        raw_text = await self._request_with_retry(system_prompt, user_payload, client)
        return parse_evaluation_response(raw_text, [item.content_hash for item in items])

    async def health_check(self, client: httpx.AsyncClient) -> str:
        """Run a minimal prompt to verify credentials and connectivity."""
        system = 'Respond strictly with JSON: {"status": "ok"}'
        user = "Ping"
        return await self._request_with_retry(system, user, client)

    async def _request_with_retry(
        self,
        system_prompt: str,
        user_content: str,
        client: httpx.AsyncClient,
    ) -> str:
        last_exc: Exception | None = None
        attempts = self.config.max_retries + 1

        for attempt in range(1, attempts + 1):
            try:
                return await self._complete(system_prompt, user_content, client)
            except httpx.HTTPStatusError as exc:
                status = exc.response.status_code
                body_preview = exc.response.text[:300]
                if status in (429, 500, 502, 503, 504) and attempt < attempts:
                    backoff = self._compute_retry_delay(exc.response, attempt)
                    logger.warning(
                        "%s returned HTTP %d (attempt %d/%d); retrying in %.1fs",
                        self.provider_name,
                        status,
                        attempt,
                        attempts,
                        backoff,
                    )
                    await asyncio.sleep(backoff)
                    last_exc = exc
                    continue
                raise AIProviderError(
                    f"{self.provider_name} HTTP {status}: {body_preview}"
                ) from exc
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                if attempt < attempts:
                    backoff = 2.0 ** (attempt - 1)
                    logger.warning(
                        "%s network error (attempt %d/%d): %s; retrying in %.1fs",
                        self.provider_name,
                        attempt,
                        attempts,
                        exc,
                        backoff,
                    )
                    await asyncio.sleep(backoff)
                    last_exc = exc
                    continue
                raise AIProviderError(f"{self.provider_name} network error: {exc}") from exc

        raise AIProviderError(f"{self.provider_name} failed after {attempts} attempts: {last_exc}")

    @staticmethod
    def _compute_retry_delay(response: httpx.Response, attempt: int) -> float:
        """Honor Retry-After header or provider 'try again in Xs' hints on HTTP 429."""
        if response.status_code == 429:
            retry_after = response.headers.get("retry-after")
            if retry_after:
                try:
                    return min(max(float(retry_after) + 0.5, 1.0), 65.0)
                except ValueError:
                    pass
            match = RETRY_IN_SECONDS_PATTERN.search(response.text)
            if match:
                return min(max(float(match.group(1)) + 0.5, 1.0), 65.0)
        return float(2.0 ** (attempt - 1))
