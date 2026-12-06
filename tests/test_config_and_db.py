"""Tests for configuration loading, validation, and SQLite database operations."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from src.config import AIConfig, load_config
from src.models import EvaluationResult, ItemStatus, NewsItem, RunStats
from src.storage.database import Database


def test_load_config_from_example(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "bot-token-123")
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "999999")
    monkeypatch.setenv("GEMINI_API_KEY", "gem-key-xyz")

    cfg = load_config(Path("config.example.yaml"), env_path=None)
    assert cfg.ai.provider == "gemini"
    assert cfg.get_active_ai_api_key() == "gem-key-xyz"
    assert cfg.secrets.telegram_bot_token == "bot-token-123"
    assert cfg.secrets.telegram_chat_id == "999999"
    assert cfg.filtering.min_importance == 7
    assert len(cfg.sources.rss) >= 4


def test_openai_compatible_requires_base_url() -> None:
    with pytest.raises(ValueError, match="base_url"):
        AIConfig(provider="openai_compatible", model="llama3.1")

    cfg = AIConfig(
        provider="openai_compatible",
        model="llama3.1",
        base_url="http://localhost:11434/v1",
    )
    assert cfg.base_url == "http://localhost:11434/v1"


def test_database_crud_and_cve_cooldown() -> None:
    with Database(":memory:") as db:
        item = NewsItem(
            content_hash="abc123",
            source_name="BleepingComputer",
            source_type="rss",
            source_credibility_tier=2,
            title="Critical RCE in ExampleApp (CVE-2026-10001)",
            url="https://example.com/news/1",
            published_at=datetime.now(timezone.utc),
            raw_summary="A critical vulnerability.",
            cve_ids=["CVE-2026-10001"],
        )

        assert not db.item_exists("abc123")
        db.save_item(item, ItemStatus.NEW)
        assert db.item_exists("abc123")

        ev = EvaluationResult(
            item_hash="abc123",
            importance_score=9,
            credibility_score=8,
            category="cve",
            watchlist_matches=["exampleapp"],
            summary="Remote code execution in ExampleApp.",
            why_it_matters="Patch immediately.",
            should_notify=True,
        )
        db.update_item_evaluation("abc123", ev, ItemStatus.NOTIFIED)
        stored = db.get_item("abc123")
        assert stored is not None
        assert stored["status"] == "notified"
        assert stored["importance_score"] == 9

        # CVE cooldown & CISA KEV escalation
        db.record_notified_cve("CVE-2026-10001", "rss")
        assert db.is_cve_in_cooldown("CVE-2026-10001", cooldown_days=7)
        # Escalation to CISA KEV should bypass non-KEV cooldown
        assert not db.is_cve_in_cooldown(
            "CVE-2026-10001",
            cooldown_days=7,
            allow_kev_escalation=True,
            incoming_source_type="cisa_kev",
        )
        # Once recorded as CISA KEV, even KEV is in cooldown
        db.record_notified_cve("CVE-2026-10001", "cisa_kev")
        assert db.is_cve_in_cooldown(
            "CVE-2026-10001",
            cooldown_days=7,
            allow_kev_escalation=True,
            incoming_source_type="cisa_kev",
        )

        stats = RunStats(fetched_count=10, new_count=2, evaluated_count=2, notified_count=1)
        run_id = db.record_run(stats)
        assert run_id >= 1
        runs = db.get_recent_runs(limit=5)
        assert len(runs) == 1
        assert runs[0]["notified_count"] == 1
