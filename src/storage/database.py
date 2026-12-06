"""SQLite persistence for seen items, CVE cooldown tracking, and run telemetry."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from src.models import EvaluationResult, ItemStatus, NewsItem, RunStats

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS items (
    content_hash TEXT PRIMARY KEY,
    source_name TEXT NOT NULL,
    source_type TEXT NOT NULL,
    source_credibility_tier INTEGER NOT NULL,
    title TEXT NOT NULL,
    url TEXT NOT NULL,
    published_at TEXT NOT NULL,
    raw_summary TEXT NOT NULL DEFAULT '',
    cve_ids_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'new',
    importance_score INTEGER,
    credibility_score INTEGER,
    category TEXT,
    evaluation_json TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_items_status ON items(status);
CREATE INDEX IF NOT EXISTS idx_items_published_at ON items(published_at);

CREATE TABLE IF NOT EXISTS notified_cves (
    cve_id TEXT PRIMARY KEY,
    first_notified_at TEXT NOT NULL,
    last_notified_at TEXT NOT NULL,
    source_type TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    fetched_count INTEGER NOT NULL DEFAULT 0,
    new_count INTEGER NOT NULL DEFAULT 0,
    evaluated_count INTEGER NOT NULL DEFAULT 0,
    notified_count INTEGER NOT NULL DEFAULT 0,
    filtered_count INTEGER NOT NULL DEFAULT 0,
    suppressed_count INTEGER NOT NULL DEFAULT 0,
    errors_json TEXT NOT NULL DEFAULT '[]',
    provider TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT ''
);
"""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Database:
    """Lightweight SQLite state store for the Cybersecurity News Filter."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            if str(self.db_path) != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.executescript(SCHEMA_SQL)

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "Database":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def item_exists(self, content_hash: str) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM items WHERE content_hash = ? LIMIT 1",
            (content_hash,),
        ).fetchone()
        return row is not None

    def save_item(self, item: NewsItem, status: ItemStatus = ItemStatus.NEW) -> None:
        now = _utc_now_iso()
        with self._conn:
            self._conn.execute(
                """
                INSERT OR IGNORE INTO items (
                    content_hash, source_name, source_type, source_credibility_tier,
                    title, url, published_at, raw_summary, cve_ids_json,
                    status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item.content_hash,
                    item.source_name,
                    item.source_type,
                    item.source_credibility_tier,
                    item.title,
                    item.url,
                    item.published_at.isoformat(),
                    item.raw_summary,
                    json.dumps(item.cve_ids),
                    status.value,
                    now,
                    now,
                ),
            )

    def update_item_evaluation(
        self,
        content_hash: str,
        evaluation: EvaluationResult,
        status: ItemStatus,
    ) -> None:
        now = _utc_now_iso()
        with self._conn:
            self._conn.execute(
                """
                UPDATE items
                SET status = ?,
                    importance_score = ?,
                    credibility_score = ?,
                    category = ?,
                    evaluation_json = ?,
                    updated_at = ?
                WHERE content_hash = ?
                """,
                (
                    status.value,
                    evaluation.importance_score,
                    evaluation.credibility_score,
                    evaluation.category,
                    evaluation.model_dump_json(),
                    now,
                    content_hash,
                ),
            )

    def update_item_status(self, content_hash: str, status: ItemStatus) -> None:
        now = _utc_now_iso()
        with self._conn:
            self._conn.execute(
                "UPDATE items SET status = ?, updated_at = ? WHERE content_hash = ?",
                (status.value, now, content_hash),
            )

    def get_item(self, content_hash: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT * FROM items WHERE content_hash = ?",
            (content_hash,),
        ).fetchone()
        return dict(row) if row else None

    def is_cve_in_cooldown(
        self,
        cve_id: str,
        cooldown_days: int,
        allow_kev_escalation: bool = False,
        incoming_source_type: str = "",
    ) -> bool:
        """Return True if a CVE was already alerted within cooldown_days.

        If allow_kev_escalation is True and the incoming item is from CISA KEV while
        the previously recorded notification was NOT from CISA KEV, returns False so
        the escalation alert is still delivered.
        """
        if cooldown_days <= 0:
            return False

        row = self._conn.execute(
            "SELECT last_notified_at, source_type FROM notified_cves WHERE cve_id = ?",
            (cve_id.upper(),),
        ).fetchone()
        if not row:
            return False

        if allow_kev_escalation and incoming_source_type == "cisa_kev" and row["source_type"] != "cisa_kev":
            return False

        last_dt = datetime.fromisoformat(row["last_notified_at"])
        if last_dt.tzinfo is None:
            last_dt = last_dt.replace(tzinfo=timezone.utc)
        cutoff = datetime.now(timezone.utc) - timedelta(days=cooldown_days)
        return last_dt >= cutoff

    def record_notified_cve(self, cve_id: str, source_type: str) -> None:
        now = _utc_now_iso()
        cve_upper = cve_id.upper()
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO notified_cves (cve_id, first_notified_at, last_notified_at, source_type)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(cve_id) DO UPDATE SET
                    last_notified_at = excluded.last_notified_at,
                    source_type = CASE
                        WHEN excluded.source_type = 'cisa_kev' THEN 'cisa_kev'
                        ELSE notified_cves.source_type
                    END
                """,
                (cve_upper, now, now, source_type),
            )

    def record_run(self, stats: RunStats) -> int:
        with self._conn:
            cur = self._conn.execute(
                """
                INSERT INTO runs (
                    started_at, finished_at, fetched_count, new_count,
                    evaluated_count, notified_count, filtered_count,
                    suppressed_count, errors_json, provider, model
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    stats.started_at.isoformat(),
                    stats.finished_at.isoformat() if stats.finished_at else None,
                    stats.fetched_count,
                    stats.new_count,
                    stats.evaluated_count,
                    stats.notified_count,
                    stats.filtered_count,
                    stats.suppressed_count,
                    json.dumps(stats.errors),
                    stats.provider,
                    stats.model,
                ),
            )
            return int(cur.lastrowid or 0)

    def get_recent_runs(self, limit: int = 10) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM runs ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]
