"""Tests for Telegram formatting, threshold gating, and end-to-end PipelineRunner."""

from __future__ import annotations

from datetime import datetime, timezone

import httpx
import pytest

from src.ai.base import BaseAIProvider
from src.config import AIConfig, Config, FilteringConfig, SecretsConfig, TelegramConfig
from src.fetchers.base import BaseFetcher
from src.models import EvaluationResult, NewsItem
from src.notifier.telegram import (
    TelegramNotifier,
    format_alert_html,
    format_digest_html,
    split_telegram_message,
)
from src.pipeline.runner import PipelineRunner, should_notify_item
from src.storage.database import Database


class _FakeFetcher(BaseFetcher):
    def __init__(self, items: list[NewsItem]) -> None:
        self._items = items

    @property
    def name(self) -> str:
        return "FakeFetcher"

    async def fetch(self, client: httpx.AsyncClient) -> list[NewsItem]:
        return self._items


class _FailingFetcher(BaseFetcher):
    @property
    def name(self) -> str:
        return "BrokenFeed"

    async def fetch(self, client: httpx.AsyncClient) -> list[NewsItem]:
        raise RuntimeError("upstream timeout")


class _FakeAIProvider(BaseAIProvider):
    def __init__(self, responses: dict[str, EvaluationResult]) -> None:
        super().__init__(AIConfig(provider="gemini", model="mock"), api_key="mock")
        self._responses = responses

    @property
    def provider_name(self) -> str:
        return "mock"

    async def _complete(self, system_prompt: str, user_content: str, client: httpx.AsyncClient) -> str:
        return ""

    async def evaluate_batch(
        self,
        items: list[NewsItem],
        system_prompt: str,
        client: httpx.AsyncClient,
    ) -> list[EvaluationResult]:
        return [self._responses[i.content_hash] for i in items if i.content_hash in self._responses]


def test_should_notify_item_rules() -> None:
    filtering = FilteringConfig(
        min_importance=7,
        min_credibility=7,
        always_notify_cisa_kev=True,
        watchlist_min_importance=5,
        watchlist=["nginx"],
    )
    rss_item = NewsItem(
        content_hash="x",
        source_name="THN",
        source_type="rss",
        title="Test",
        url="https://example.com",
        published_at=datetime.now(timezone.utc),
    )
    kev_item = rss_item.model_copy(update={"source_type": "cisa_kev", "source_name": "CISA KEV"})

    low_eval = EvaluationResult(
        item_hash="x", importance_score=5, credibility_score=8, summary="s", why_it_matters="w"
    )
    assert not should_notify_item(rss_item, low_eval, filtering)
    # Watchlist lowers importance bar to 5
    watch_eval = low_eval.model_copy(update={"watchlist_matches": ["nginx"]})
    assert should_notify_item(rss_item, watch_eval, filtering)
    # Low credibility blocks even high importance
    uncredible = low_eval.model_copy(update={"importance_score": 9, "credibility_score": 4})
    assert not should_notify_item(rss_item, uncredible, filtering)
    # CISA KEV always notifies when enabled
    assert should_notify_item(kev_item, uncredible, filtering)


def test_telegram_formatting_and_splitting() -> None:
    item = NewsItem(
        content_hash="h1",
        source_name="BleepingComputer",
        source_type="rss",
        title="Critical <script> Flaw in Nginx",
        url="https://example.com/a?x=1&y=2",
        published_at=datetime.now(timezone.utc),
        cve_ids=["CVE-2026-1234"],
    )
    ev = EvaluationResult(
        item_hash="h1",
        importance_score=9,
        credibility_score=9,
        category="zero_day",
        watchlist_matches=["nginx"],
        summary="Memory corruption flaw.",
        why_it_matters="Patch immediately.",
        should_notify=True,
    )
    msg = format_alert_html(item, ev)
    assert "🔴 CRITICAL | Zero-Day" in msg
    assert "&lt;script&gt;" in msg
    assert "CVE-2026-1234" in msg
    assert "[Watchlist: nginx]" in msg

    digest = format_digest_html([(item, ev), (item, ev)])
    assert "Cybersecurity News Digest (2 alerts)" in digest

    chunks = split_telegram_message("line\n" * 1500, max_len=1000)
    assert len(chunks) > 1
    assert all(len(c) <= 1000 for c in chunks)


@pytest.mark.asyncio
async def test_pipeline_end_to_end() -> None:
    now = datetime.now(timezone.utc)
    item_high = NewsItem(
        content_hash="high_1",
        source_name="CISA KEV",
        source_type="cisa_kev",
        source_credibility_tier=1,
        title="[CISA KEV] CVE-2026-30001 Critical RCE",
        url="https://nvd.nist.gov/vuln/detail/CVE-2026-30001",
        published_at=now,
        cve_ids=["CVE-2026-30001"],
    )
    item_noise = NewsItem(
        content_hash="noise_1",
        source_name="Blog",
        source_type="rss",
        source_credibility_tier=2,
        title="Top 10 Security Predictions for 2027",
        url="https://example.com/predictions",
        published_at=now,
    )

    sent_payloads: list[dict] = []

    def tg_handler(req: httpx.Request) -> httpx.Response:
        sent_payloads.append(req.read().decode("utf-8"))
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 1}})

    cfg = Config(
        telegram=TelegramConfig(mode="immediate", delay_between_messages_sec=0.0),
        secrets=SecretsConfig(telegram_bot_token="123456:mock-token", telegram_chat_id="123"),
    )

    fake_ai = _FakeAIProvider(
        {
            "high_1": EvaluationResult(
                item_hash="high_1",
                importance_score=10,
                credibility_score=10,
                category="zero_day",
                summary="Actively exploited RCE.",
                why_it_matters="Patch now.",
                should_notify=True,
            ),
            "noise_1": EvaluationResult(
                item_hash="noise_1",
                importance_score=2,
                credibility_score=5,
                category="noise",
                summary="Opinion piece.",
                why_it_matters="Low impact.",
                should_notify=False,
            ),
        }
    )

    transport = httpx.MockTransport(tg_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        with Database(":memory:") as db:
            runner = PipelineRunner(
                cfg,
                db,
                fetchers=[_FakeFetcher([item_high, item_noise]), _FailingFetcher()],
                ai_provider=fake_ai,
                notifier=TelegramNotifier("123456:mock-token", "123", cfg.telegram),
                http_client=client,
            )
            progress_events: list[dict] = []
            stats = await runner.run_once(dry_run=False, on_progress=progress_events.append)

            assert stats.fetched_count == 2
            assert stats.new_count == 2
            assert stats.evaluated_count == 2
            assert stats.notified_count == 1
            assert stats.filtered_count == 1
            assert len(stats.errors) == 1  # From _FailingFetcher (isolated!)
            assert len(sent_payloads) == 1
            assert db.is_cve_in_cooldown("CVE-2026-30001", cooldown_days=7)
            assert progress_events[0]["stage"] == "starting"
            assert progress_events[-1]["stage"] == "completed"
            assert progress_events[-1]["percent"] == 100

            # Second run should deduplicate both items cleanly
            stats2 = await runner.run_once(dry_run=False)
            assert stats2.new_count == 0
            assert stats2.notified_count == 0
