"""Core domain models for the Cybersecurity News Filter."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


class ItemStatus(str, Enum):
    """Lifecycle status of an ingested news item."""

    NEW = "new"
    FILTERED = "filtered"
    SUPPRESSED = "suppressed"
    NOTIFIED = "notified"
    ERROR = "error"


CategoryType = Literal[
    "zero_day",
    "cve",
    "breach",
    "malware",
    "advisory",
    "industry",
    "noise",
]


class NewsItem(BaseModel):
    """Canonical representation of an article, advisory, or CVE from any source."""

    content_hash: str
    source_name: str
    source_type: Literal["rss", "cisa_kev", "nvd", "ghsa", "custom"]
    source_credibility_tier: int = Field(default=2, ge=1, le=3)
    title: str
    url: str
    published_at: datetime
    raw_summary: str = ""
    cve_ids: list[str] = Field(default_factory=list)
    extra: dict[str, Any] = Field(default_factory=dict)


class EvaluationResult(BaseModel):
    """Structured AI evaluation for a single NewsItem."""

    item_hash: str
    importance_score: int = Field(ge=1, le=10)
    credibility_score: int = Field(ge=1, le=10)
    category: CategoryType = "industry"
    watchlist_matches: list[str] = Field(default_factory=list)
    summary: str
    why_it_matters: str
    should_notify: bool = False


class RunStats(BaseModel):
    """Telemetry recorded for each pipeline execution cycle."""

    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    finished_at: datetime | None = None
    fetched_count: int = 0
    new_count: int = 0
    evaluated_count: int = 0
    notified_count: int = 0
    filtered_count: int = 0
    suppressed_count: int = 0
    errors: list[str] = Field(default_factory=list)
    provider: str = ""
    model: str = ""
