"""GitHub Security Advisories (GHSA) REST API fetcher."""

from __future__ import annotations

import logging
from datetime import datetime, timezone

import httpx

from src.config import GHSAConfig
from src.fetchers.base import BaseFetcher
from src.models import NewsItem
from src.pipeline.dedup import clean_text, compute_content_hash, extract_cve_ids

logger = logging.getLogger(__name__)

GHSA_API_URL = "https://api.github.com/advisories"


class GHSAFetcher(BaseFetcher):
    """Fetches recent reviewed GitHub Security Advisories."""

    def __init__(self, config: GHSAConfig, *, github_token: str = "") -> None:
        self._config = config
        self._github_token = github_token

    @property
    def name(self) -> str:
        return "GitHub_Advisories"

    async def fetch(self, client: httpx.AsyncClient) -> list[NewsItem]:
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "CybersecurityNewsFilter/1.0",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self._github_token:
            headers["Authorization"] = f"Bearer {self._github_token}"

        items: list[NewsItem] = []
        allowed_severities = {s.lower() for s in self._config.severities}

        params = {
            "type": "reviewed",
            "per_page": str(self._config.max_results),
            "sort": "published",
            "direction": "desc",
        }
        response = await client.get(GHSA_API_URL, params=params, headers=headers)
        response.raise_for_status()
        advisories = response.json()

        for adv in advisories:
            severity = str(adv.get("severity", "")).lower()
            if allowed_severities and severity not in allowed_severities:
                continue

            ghsa_id = str(adv.get("ghsa_id", "")).strip()
            cve_id = str(adv.get("cve_id") or "").strip().upper()
            summary_title = str(adv.get("summary") or ghsa_id).strip()
            description = str(adv.get("description") or "")
            url = str(adv.get("html_url") or "").strip()
            published_str = str(adv.get("published_at") or "")

            published_at = self._parse_iso(published_str)
            prefix = f"[{severity.upper()}] "
            id_tag = f"{cve_id} / {ghsa_id}" if cve_id else ghsa_id
            title = f"{prefix}{id_tag}: {summary_title}"

            cves = extract_cve_ids(cve_id, title, description)
            content_hash = compute_content_hash(url, "GitHub Advisories", title)

            items.append(
                NewsItem(
                    content_hash=content_hash,
                    source_name="GitHub Advisories",
                    source_type="ghsa",
                    source_credibility_tier=1,
                    title=title,
                    url=url,
                    published_at=published_at,
                    raw_summary=clean_text(description, max_len=1200),
                    cve_ids=cves,
                    extra={"ghsa_id": ghsa_id, "severity": severity},
                )
            )

        logger.debug("Fetched %d items from %s", len(items), self.name)
        return items

    @staticmethod
    def _parse_iso(value: str) -> datetime:
        if value:
            try:
                dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
                return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
            except ValueError:
                pass
        return datetime.now(timezone.utc)
