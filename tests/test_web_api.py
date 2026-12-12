"""Tests for the FastAPI Web UI endpoints and static asset serving."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest
import yaml

from src.models import EvaluationResult, ItemStatus, NewsItem, RunStats
from src.storage.database import Database
from src.web.app import create_app


def _setup_temp_app(tmp_path: Path):
    db_path = tmp_path / "test.db"
    cfg_path = tmp_path / "config.yaml"

    with Path("config.example.yaml").open("r", encoding="utf-8") as f:
        raw = yaml.safe_load(f)
    raw["app"]["database_path"] = str(db_path)
    with cfg_path.open("w", encoding="utf-8") as f:
        yaml.safe_dump(raw, f, sort_keys=False)

    with Database(db_path) as db:
        item = NewsItem(
            content_hash="web_item_1",
            source_name="CISA KEV",
            source_type="cisa_kev",
            source_credibility_tier=1,
            title="[CISA KEV] CVE-2026-41209 FortiOS RCE",
            url="https://nvd.nist.gov/vuln/detail/CVE-2026-41209",
            published_at=datetime.now(timezone.utc),
            raw_summary="Critical RCE in FortiOS.",
            cve_ids=["CVE-2026-41209"],
        )
        db.save_item(item, ItemStatus.NEW)
        db.update_item_evaluation(
            "web_item_1",
            EvaluationResult(
                item_hash="web_item_1",
                importance_score=10,
                credibility_score=10,
                category="zero_day",
                watchlist_matches=["fortinet"],
                summary="Actively exploited FortiOS RCE.",
                why_it_matters="Patch immediately.",
                should_notify=True,
            ),
            ItemStatus.NOTIFIED,
        )
        db.record_run(
            RunStats(
                fetched_count=20,
                new_count=1,
                evaluated_count=1,
                notified_count=1,
                provider="gemini",
                model="gemini-2.5-flash",
            )
        )

    app = create_app(config_path=cfg_path, env_path=None)
    return app, cfg_path


@pytest.mark.asyncio
async def test_web_ui_html_and_overview(tmp_path: Path) -> None:
    app, _ = _setup_temp_app(tmp_path)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r_html = await client.get("/")
        assert r_html.status_code == 200
        assert "CyberFilter" in r_html.text

        r_over = await client.get("/api/overview")
        assert r_over.status_code == 200
        data = r_over.json()
        assert data["stats"]["counts"]["notified"] == 1
        assert data["stats"]["last_24h"]["cisa_kev"] == 1
        assert data["engine"]["model"] == "gemini-2.5-flash"


@pytest.mark.asyncio
async def test_web_items_filtering_and_runs(tmp_path: Path) -> None:
    app, _ = _setup_temp_app(tmp_path)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r_items = await client.get("/api/items?status=notified&watchlist_only=true&q=FortiOS")
        assert r_items.status_code == 200
        items = r_items.json()["items"]
        assert len(items) == 1
        assert items[0]["cve_ids"] == ["CVE-2026-41209"]

        r_empty = await client.get("/api/items?status=filtered")
        assert r_empty.json()["count"] == 0

        r_runs = await client.get("/api/runs")
        assert r_runs.status_code == 200
        assert r_runs.json()["count"] == 1
        assert r_runs.json()["runs"][0]["notified_count"] == 1


@pytest.mark.asyncio
async def test_web_settings_and_sources_roundtrip(tmp_path: Path) -> None:
    app, cfg_path = _setup_temp_app(tmp_path)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r_get = await client.get("/api/settings")
        assert r_get.status_code == 200
        settings = r_get.json()
        settings["filtering"]["min_importance"] = 8
        settings["filtering"]["watchlist"].append("paloalto")

        r_put = await client.put(
            "/api/settings",
            json={
                "poll_interval_minutes": 15,
                "filtering": settings["filtering"],
            },
        )
        assert r_put.status_code == 200

        # Verify persisted to config.yaml
        r_get2 = await client.get("/api/settings")
        assert r_get2.json()["filtering"]["min_importance"] == 8
        assert "paloalto" in r_get2.json()["filtering"]["watchlist"]
        assert r_get2.json()["app"]["poll_interval_minutes"] == 15

        # Sources roundtrip
        r_src = await client.get("/api/sources")
        assert r_src.status_code == 200
        sources = r_src.json()["sources"]
        sources["cisa_kev"]["enabled"] = False
        r_src_put = await client.put("/api/sources", json=sources)
        assert r_src_put.status_code == 200
        assert (await client.get("/api/sources")).json()["sources"]["cisa_kev"]["enabled"] is False


@pytest.mark.asyncio
async def test_web_poll_status_idle_and_favicon(tmp_path: Path) -> None:
    app, _ = _setup_temp_app(tmp_path)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r_status = await client.get("/api/poll/status")
        assert r_status.status_code == 200
        data = r_status.json()
        assert data["running"] is False
        assert data["stage"] == "idle"
        assert data["percent"] == 0

        r_fav = await client.get("/favicon.ico")
        assert r_fav.status_code == 200
        assert "svg" in r_fav.headers["content-type"]
