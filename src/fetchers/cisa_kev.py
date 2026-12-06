"""CISA Known Exploited Vulnerabilities (KEV) catalog fetcher."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

import httpx

from src.config import CISAKEVConfig
from src.fetchers.base import BaseFetcher
from src.models import NewsItem
from src.pipeline.dedup import clean_text, compute_content_hash, extract_cve_ids

logger = logging.getLogger(__name__)

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
CISA_KEV_CATALOG_PAGE = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"


class CISAKEVFetcher(BaseFetcher):
    """Fetches recently added vulnerabilities from the official CISA KEV JSON feed."""

    def __init__(self, config: CISAKEVConfig) -> None:
        self._config = config

    @property
    def name(self) -> str:
        return "CISA_KEV"

    async def fetch(self, client: httpx.AsyncClient) -> list[NewsItem]:
        response = await client.get(CISA_KEV_URL, follow_redirects=True)
        response.raise_for_status()
        payload = response.json()

        vulns = payload.get("vulnerabilities", [])
        cutoff = datetime.now(timezone.utc) - timedelta(days=self._config.lookback_days)
        items: list[NewsItem] = []

        for vuln in vulns:
            date_added_str = str(vuln.get("dateAdded", "")).strip()
            if not date_added_str:
                continue
            try:
                added_dt = datetime.strptime(date_added_str, "%Y-%m-%d").replace(
                    tzinfo=timezone.utc
                )
            except ValueError:
                continue

            # Add 24h grace on date-only field so same-day entries aren't prematurely dropped
            if added_dt + timedelta(hours=24) < cutoff:
                continue

            cve_id = str(vuln.get("cveID", "")).strip().upper()
            vendor = str(vuln.get("vendorProject", "")).strip()
            product = str(vuln.get("product", "")).strip()
            vuln_name = str(vuln.get("vulnerabilityName", "")).strip()
            short_desc = str(vuln.get("shortDescription", "")).strip()
            required_action = str(vuln.get("requiredAction", "")).strip()
            due_date = str(vuln.get("dueDate", "")).strip()
            ransomware = str(vuln.get("knownRansomwareCampaignUse", "Unknown")).strip()

            title = f"[CISA KEV] {cve_id}: {vendor} {product} — {vuln_name}".strip()
            url = f"https://nvd.nist.gov/vuln/detail/{cve_id}" if cve_id else CISA_KEV_CATALOG_PAGE
            summary = clean_text(
                f"{short_desc} Required action: {required_action} "
                f"(Due: {due_date}, Ransomware use: {ransomware}).",
                max_len=1200,
            )

            cves = extract_cve_ids(cve_id, title, summary)
            content_hash = compute_content_hash(f"cisa_kev://{cve_id}", "CISA KEV", title)

            items.append(
                NewsItem(
                    content_hash=content_hash,
                    source_name="CISA KEV",
                    source_type="cisa_kev",
                    source_credibility_tier=1,
                    title=title,
                    url=url,
                    published_at=added_dt,
                    raw_summary=summary,
                    cve_ids=cves,
                    extra={
                        "vendor": vendor,
                        "product": product,
                        "due_date": due_date,
                        "ransomware": ransomware,
                    },
                )
            )

        logger.debug("Fetched %d recent KEV items from %s", len(items), self.name)
        return items
