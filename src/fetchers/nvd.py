"""NVD CVE API v2.0 fetcher."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from src.config import NVDConfig
from src.fetchers.base import BaseFetcher
from src.models import NewsItem
from src.pipeline.dedup import clean_text, compute_content_hash

logger = logging.getLogger(__name__)

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class NVDFetcher(BaseFetcher):
    """Fetches recently published high-severity CVEs from NVD API v2.0."""

    def __init__(
        self,
        config: NVDConfig,
        *,
        api_key: str = "",
        lookback_hours: int = 48,
    ) -> None:
        self._config = config
        self._api_key = api_key
        self._lookback_hours = lookback_hours

    @property
    def name(self) -> str:
        return "NVD_API"

    async def fetch(self, client: httpx.AsyncClient) -> list[NewsItem]:
        now = datetime.now(timezone.utc)
        start = now - timedelta(hours=self._lookback_hours)

        params = {
            "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "pubEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "resultsPerPage": str(self._config.max_results),
        }
        headers: dict[str, str] = {"User-Agent": "CybersecurityNewsFilter/1.0"}
        if self._api_key:
            headers["apiKey"] = self._api_key

        response = await client.get(NVD_API_URL, params=params, headers=headers)
        response.raise_for_status()
        payload = response.json()

        items: list[NewsItem] = []
        for entry in payload.get("vulnerabilities", []):
            cve = entry.get("cve", {})
            cve_id = str(cve.get("id", "")).strip().upper()
            if not cve_id:
                continue

            cvss_score, cvss_severity = self._extract_cvss(cve.get("metrics", {}))
            if cvss_score is None or cvss_score < self._config.min_cvss:
                continue

            desc = self._extract_english_description(cve.get("descriptions", []))
            published_str = str(cve.get("published", ""))
            published_at = self._parse_iso(published_str)

            title = f"{cve_id} (CVSS {cvss_score:.1f} {cvss_severity})"
            url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
            summary = clean_text(desc, max_len=1200)
            content_hash = compute_content_hash(url, "NVD", title)

            items.append(
                NewsItem(
                    content_hash=content_hash,
                    source_name="NVD",
                    source_type="nvd",
                    source_credibility_tier=1,
                    title=title,
                    url=url,
                    published_at=published_at,
                    raw_summary=summary,
                    cve_ids=[cve_id],
                    extra={"cvss_score": cvss_score, "cvss_severity": cvss_severity},
                )
            )

        logger.debug("Fetched %d qualifying CVEs from %s", len(items), self.name)
        return items

    @staticmethod
    def _extract_cvss(metrics: dict[str, Any]) -> tuple[float | None, str]:
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
            entries = metrics.get(key)
            if entries and isinstance(entries, list):
                cvss_data = entries[0].get("cvssData", {})
                score = cvss_data.get("baseScore")
                severity = str(cvss_data.get("baseSeverity", "")).upper()
                if score is not None:
                    return float(score), severity
        return None, ""

    @staticmethod
    def _extract_english_description(descriptions: list[dict[str, Any]]) -> str:
        for d in descriptions:
            if d.get("lang") == "en":
                return str(d.get("value", ""))
        if descriptions:
            return str(descriptions[0].get("value", ""))
        return ""

    @staticmethod
    def _parse_iso(value: str) -> datetime:
        if value:
            try:
                dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
                return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
            except ValueError:
                pass
        return datetime.now(timezone.utc)
