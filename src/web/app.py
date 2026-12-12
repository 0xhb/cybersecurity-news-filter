"""FastAPI backend serving the minimalist CyberFilter Web UI and REST API."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from src.ai.factory import create_ai_provider
from src.config import (
    AIConfig,
    Config,
    FilteringConfig,
    SourcesConfig,
    TelegramConfig,
    load_config,
    save_config_yaml,
)
from src.models import EvaluationResult, NewsItem
from src.notifier.telegram import TelegramNotifier
from src.pipeline.runner import PipelineRunner
from src.storage.database import Database

STATIC_DIR = Path(__file__).parent / "static"


class SettingsUpdatePayload(BaseModel):
    poll_interval_minutes: int | None = None
    ai: AIConfig | None = None
    filtering: FilteringConfig | None = None
    telegram: TelegramConfig | None = None


def create_app(
    config_path: str | Path = "config.yaml",
    env_path: str | Path | None = ".env",
) -> FastAPI:
    """Create and configure the FastAPI application."""
    app = FastAPI(title="CyberFilter Web UI", version="1.0.0")
    cfg_path = Path(config_path)
    env_file = Path(env_path) if env_path is not None else None
    poll_lock = asyncio.Lock()
    poll_state: dict[str, Any] = {
        "running": False,
        "dry_run": False,
        "stage": "idle",
        "percent": 0,
        "message": "",
        "started_at": None,
        "finished_at": None,
        "elapsed_seconds": 0.0,
        "logs": [],
        "stats": None,
        "error": None,
    }
    background_tasks: set[asyncio.Task[Any]] = set()

    def _poll_snapshot() -> dict[str, Any]:
        snap = dict(poll_state)
        if snap["started_at"]:
            start_dt = datetime.fromisoformat(snap["started_at"])
            end_dt = (
                datetime.fromisoformat(snap["finished_at"])
                if snap["finished_at"]
                else datetime.now(timezone.utc)
            )
            snap["elapsed_seconds"] = round(max(0.0, (end_dt - start_dt).total_seconds()), 1)
        return snap

    def _cfg() -> Config:
        return load_config(cfg_path, env_file)

    def _db(cfg: Config) -> Database:
        return Database(cfg.app.database_path)

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/favicon.ico", include_in_schema=False)
    async def favicon() -> Any:
        from fastapi.responses import Response

        svg = (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none">'
            '<path d="M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3z" '
            'fill="#1D4ED8" fill-opacity="0.22" stroke="#3B82F6" stroke-width="2"/>'
            '<path d="M9 12l2 2 4-4" stroke="#3B82F6" stroke-width="2" '
            'stroke-linecap="round" stroke-linejoin="round"/></svg>'
        )
        return Response(content=svg, media_type="image/svg+xml")

    @app.get("/api/overview")
    async def get_overview() -> dict[str, Any]:
        cfg = _cfg()
        with _db(cfg) as db:
            stats = db.get_overview_stats()
            recent = db.get_recent_runs(limit=1)

        enabled_sources = (
            int(cfg.sources.cisa_kev.enabled)
            + int(cfg.sources.nvd.enabled)
            + int(cfg.sources.ghsa.enabled)
            + sum(1 for r in cfg.sources.rss if r.enabled)
        )
        return {
            "stats": stats,
            "engine": {
                "provider": cfg.ai.provider,
                "model": cfg.ai.model,
                "poll_interval_minutes": cfg.app.poll_interval_minutes,
                "telegram_configured": bool(
                    cfg.secrets.telegram_bot_token and cfg.secrets.telegram_chat_id
                ),
                "enabled_sources": enabled_sources,
                "is_polling": poll_lock.locked(),
                "last_run": recent[0] if recent else None,
            },
        }

    @app.get("/api/items")
    async def get_items(
        status: str = Query(default="all"),
        q: str = Query(default=""),
        watchlist_only: bool = Query(default=False),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> dict[str, Any]:
        cfg = _cfg()
        with _db(cfg) as db:
            items = db.list_items(
                status=status,
                search=q or None,
                watchlist_only=watchlist_only,
                limit=limit,
            )
        return {"items": items, "count": len(items)}

    @app.post("/api/items/{content_hash}/resend")
    async def resend_item(content_hash: str) -> dict[str, Any]:
        cfg = _cfg()
        with _db(cfg) as db:
            row = db.get_item(content_hash)
        if not row:
            raise HTTPException(status_code=404, detail="Item not found")

        eval_raw = json.loads(row["evaluation_json"]) if row.get("evaluation_json") else None
        if eval_raw:
            evaluation = EvaluationResult.model_validate(eval_raw)
        else:
            evaluation = EvaluationResult(
                item_hash=row["content_hash"],
                importance_score=row.get("importance_score") or 7,
                credibility_score=row.get("credibility_score") or 7,
                category=row.get("category") or "industry",
                summary=row.get("raw_summary") or row["title"],
                why_it_matters="Manually re-sent from CyberFilter Web UI.",
                should_notify=True,
            )

        item = NewsItem(
            content_hash=row["content_hash"],
            source_name=row["source_name"],
            source_type=row["source_type"],
            source_credibility_tier=row["source_credibility_tier"],
            title=row["title"],
            url=row["url"],
            published_at=datetime.fromisoformat(row["published_at"]),
            raw_summary=row.get("raw_summary") or "",
            cve_ids=json.loads(row.get("cve_ids_json") or "[]"),
        )

        notifier = TelegramNotifier(
            bot_token=cfg.secrets.telegram_bot_token,
            chat_id=cfg.secrets.telegram_chat_id,
            config=cfg.telegram,
        )
        try:
            async with httpx.AsyncClient() as client:
                await notifier.send_alerts([(item, evaluation)], client, dry_run=False)
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

        return {"ok": True, "message": "Alert sent to Telegram."}

    @app.get("/api/poll/status")
    async def get_poll_status() -> dict[str, Any]:
        return _poll_snapshot()

    @app.post("/api/poll", status_code=202)
    async def trigger_poll(dry_run: bool = Query(default=False)) -> dict[str, Any]:
        if poll_lock.locked() or poll_state["running"]:
            raise HTTPException(status_code=409, detail="A poll cycle is already running.")

        now_iso = datetime.now(timezone.utc).isoformat()
        poll_state.update(
            {
                "running": True,
                "dry_run": dry_run,
                "stage": "starting",
                "percent": 1,
                "message": f"Initializing {'dry-run ' if dry_run else ''}poll...",
                "started_at": now_iso,
                "finished_at": None,
                "elapsed_seconds": 0.0,
                "logs": [
                    {
                        "ts": now_iso,
                        "stage": "starting",
                        "percent": 1,
                        "message": f"Started {'dry-run ' if dry_run else ''}poll cycle",
                        "level": "info",
                    }
                ],
                "stats": None,
                "error": None,
            }
        )

        def _on_progress(evt: dict[str, Any]) -> None:
            ts = datetime.now(timezone.utc).isoformat()
            poll_state["stage"] = evt["stage"]
            poll_state["percent"] = evt["percent"]
            poll_state["message"] = evt["message"]
            poll_state["logs"].append(
                {
                    "ts": ts,
                    "stage": evt["stage"],
                    "percent": evt["percent"],
                    "message": evt["message"],
                    "level": evt.get("level", "info"),
                }
            )
            if len(poll_state["logs"]) > 100:
                poll_state["logs"] = poll_state["logs"][-100:]

        async def _execute_poll() -> None:
            async with poll_lock:
                try:
                    cfg = _cfg()
                    with _db(cfg) as db:
                        runner = PipelineRunner(cfg, db)
                        stats = await runner.run_once(dry_run=dry_run, on_progress=_on_progress)
                    poll_state["stats"] = stats.model_dump(mode="json")
                    poll_state["stage"] = "completed"
                    poll_state["percent"] = 100
                except Exception as exc:
                    poll_state["stage"] = "failed"
                    poll_state["error"] = str(exc)
                    poll_state["message"] = f"Poll failed: {exc}"
                    poll_state["logs"].append(
                        {
                            "ts": datetime.now(timezone.utc).isoformat(),
                            "stage": "failed",
                            "percent": poll_state["percent"],
                            "message": f"Poll failed: {exc}",
                            "level": "error",
                        }
                    )
                finally:
                    poll_state["running"] = False
                    poll_state["finished_at"] = datetime.now(timezone.utc).isoformat()

        task = asyncio.create_task(_execute_poll())
        background_tasks.add(task)
        task.add_done_callback(background_tasks.discard)

        return {"ok": True, "status": _poll_snapshot()}

    @app.get("/api/settings")
    async def get_settings() -> dict[str, Any]:
        cfg = _cfg()
        return {
            "app": cfg.app.model_dump(),
            "ai": cfg.ai.model_dump(),
            "filtering": cfg.filtering.model_dump(),
            "telegram": cfg.telegram.model_dump(),
            "secrets_status": {
                "telegram": bool(cfg.secrets.telegram_bot_token and cfg.secrets.telegram_chat_id),
                "openai": bool(cfg.secrets.openai_api_key),
                "gemini": bool(cfg.secrets.gemini_api_key),
                "claude": bool(cfg.secrets.anthropic_api_key),
                "deepseek": bool(cfg.secrets.deepseek_api_key),
                "openai_compatible": bool(cfg.secrets.openai_compat_api_key),
            },
        }

    @app.put("/api/settings")
    async def update_settings(payload: SettingsUpdatePayload) -> dict[str, Any]:
        cfg = _cfg()
        if payload.poll_interval_minutes is not None:
            cfg.app.poll_interval_minutes = max(1, payload.poll_interval_minutes)
        if payload.ai is not None:
            cfg.ai = payload.ai
        if payload.filtering is not None:
            cfg.filtering = payload.filtering
        if payload.telegram is not None:
            cfg.telegram = payload.telegram

        # Validate full config before persisting
        validated = Config.model_validate(cfg.model_dump())
        save_config_yaml(validated, cfg_path)
        return {"ok": True, "message": "Settings saved to config.yaml."}

    @app.post("/api/test-ai")
    async def test_ai() -> dict[str, Any]:
        cfg = _cfg()
        try:
            provider = create_ai_provider(cfg)
            async with httpx.AsyncClient() as client:
                reply = await provider.health_check(client)
            return {
                "ok": True,
                "provider": cfg.ai.provider,
                "model": cfg.ai.model,
                "reply": reply.strip(),
            }
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    @app.post("/api/test-telegram")
    async def test_telegram() -> dict[str, Any]:
        cfg = _cfg()
        notifier = TelegramNotifier(
            bot_token=cfg.secrets.telegram_bot_token,
            chat_id=cfg.secrets.telegram_chat_id,
            config=cfg.telegram,
        )
        try:
            async with httpx.AsyncClient() as client:
                await notifier.send_test_message(client)
            return {"ok": True, "message": "Test message sent to Telegram chat."}
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    @app.get("/api/sources")
    async def get_sources() -> dict[str, Any]:
        cfg = _cfg()
        with _db(cfg) as db:
            counts_24h = db.get_source_counts_24h()
        return {
            "sources": cfg.sources.model_dump(),
            "counts_24h": counts_24h,
        }

    @app.put("/api/sources")
    async def update_sources(payload: SourcesConfig) -> dict[str, Any]:
        cfg = _cfg()
        cfg.sources = payload
        validated = Config.model_validate(cfg.model_dump())
        save_config_yaml(validated, cfg_path)
        return {"ok": True, "message": "Sources updated in config.yaml."}

    @app.get("/api/runs")
    async def get_runs(limit: int = Query(default=25, ge=1, le=200)) -> dict[str, Any]:
        cfg = _cfg()
        with _db(cfg) as db:
            raw_runs = db.get_recent_runs(limit=limit)
        runs = []
        for r in raw_runs:
            r["errors"] = json.loads(r.pop("errors_json", "[]") or "[]")
            runs.append(r)
        return {"runs": runs, "count": len(runs)}

    return app
