"""RSS / Atom feed fetcher."""

from __future__ import annotations

import calendar
import logging
from datetime import datetime, timezone

import feedparser
import httpx

from src.config import RSSSourceConfig
from src.fetchers.base import BaseFetcher
from src.models import NewsItem
from src.pipeline.dedup import clean_text, compute_content_hash, extract_cve_ids

logger = logging.getLogger(__name__)


class RSSFetcher(BaseFetcher):
    """Fetches and normalizes entries from a single RSS or Atom feed."""

    def __init__(self, source: RSSSourceConfig) -> None:
        self._source = source

    @property
    def name(self) -> str:
        return f"RSS:{self._source.name}"

    async def fetch(self, client: httpx.AsyncClient) -> list[NewsItem]:
        response = await client.get(
            self._source.url,
            headers={"User-Agent": "CybersecurityNewsFilter/1.0 (+https://github.com)"},
            follow_redirects=True,
        )
        response.raise_for_status()

        parsed = feedparser.parse(response.text)
        items: list[NewsItem] = []

        for entry in parsed.entries:
            title = clean_text(str(entry.get("title", "")), max_len=300)
            url = str(entry.get("link", "")).strip()
            if not title:
                continue

            raw_summary = str(entry.get("summary") or entry.get("description") or "")
            summary = clean_text(raw_summary, max_len=1200)
            published_at = self._parse_entry_date(entry)
            cves = extract_cve_ids(title, summary)
            content_hash = compute_content_hash(url, self._source.name, title)

            items.append(
                NewsItem(
                    content_hash=content_hash,
                    source_name=self._source.name,
                    source_type="rss",
                    source_credibility_tier=self._source.credibility_tier,
                    title=title,
                    url=url,
                    published_at=published_at,
                    raw_summary=summary,
                    cve_ids=cves,
                )
            )

        logger.debug("Fetched %d items from %s", len(items), self.name)
        return items

    @staticmethod
    def _parse_entry_date(entry: feedparser.FeedParserDict) -> datetime:
        struct = entry.get("published_parsed") or entry.get("updated_parsed")
        if struct is not None:
            try:
                ts = calendar.timegm(struct)
                return datetime.fromtimestamp(ts, tz=timezone.utc)
            except (TypeError, ValueError, OverflowError):
                pass
        return datetime.now(timezone.utc)
