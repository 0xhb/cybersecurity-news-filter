"""Tests for URL/CVE deduplication and source fetchers with mocked HTTP."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from src.config import CISAKEVConfig, GHSAConfig, NVDConfig, RSSSourceConfig
from src.fetchers.cisa_kev import CISAKEVFetcher
from src.fetchers.ghsa import GHSAFetcher
from src.fetchers.nvd import NVDFetcher
from src.fetchers.rss import RSSFetcher
from src.models import NewsItem
from src.pipeline.dedup import (
    clean_text,
    compute_content_hash,
    extract_cve_ids,
    filter_and_dedup_items,
    normalize_url,
)
from src.storage.database import Database


def test_url_normalization_and_cve_extraction() -> None:
    u1 = "https://Example.com/post/123/?utm_source=twitter&id=5&fbclid=xyz"
    u2 = "https://example.com/post/123?id=5"
    assert normalize_url(u1) == normalize_url(u2)
    assert compute_content_hash(u1, "src", "t") == compute_content_hash(u2, "src", "t")

    cves = extract_cve_ids("Exploit for cve-2026-0001 and CVE-2026-999999!", "Also CVE-2026-0001")
    assert cves == ["CVE-2026-0001", "CVE-2026-999999"]
    assert clean_text("<p>Hello &amp; <b>world</b></p>") == "Hello & world"


def test_filter_and_dedup_items() -> None:
    now = datetime.now(timezone.utc)
    with Database(":memory:") as db:
        db.record_notified_cve("CVE-2026-2222", "rss")

        items = [
            # Fresh item
            NewsItem(
                content_hash="h1",
                source_name="THN",
                source_type="rss",
                title="Zero-day in OpenSSL CVE-2026-1111",
                url="https://example.com/1",
                published_at=now,
                cve_ids=["CVE-2026-1111"],
            ),
            # Duplicate in same batch
            NewsItem(
                content_hash="h1",
                source_name="THN",
                source_type="rss",
                title="Zero-day in OpenSSL CVE-2026-1111",
                url="https://example.com/1",
                published_at=now,
                cve_ids=["CVE-2026-1111"],
            ),
            # Excluded keyword
            NewsItem(
                content_hash="h2",
                source_name="THN",
                source_type="rss",
                title="Join our Sponsored Webinar on Cloud Security",
                url="https://example.com/2",
                published_at=now,
            ),
            # Too old
            NewsItem(
                content_hash="h3",
                source_name="THN",
                source_type="rss",
                title="Old breach",
                url="https://example.com/3",
                published_at=now - timedelta(hours=72),
            ),
            # Suppressed by CVE cooldown
            NewsItem(
                content_hash="h4",
                source_name="Bleeping",
                source_type="rss",
                title="Another blog about CVE-2026-2222",
                url="https://example.com/4",
                published_at=now,
                cve_ids=["CVE-2026-2222"],
            ),
            # Escalated by CISA KEV -> should NOT be suppressed
            NewsItem(
                content_hash="h5",
                source_name="CISA KEV",
                source_type="cisa_kev",
                title="[CISA KEV] CVE-2026-2222",
                url="https://nvd.nist.gov/vuln/detail/CVE-2026-2222",
                published_at=now,
                cve_ids=["CVE-2026-2222"],
            ),
        ]

        to_eval, suppressed = filter_and_dedup_items(
            items,
            db,
            max_item_age_hours=48,
            exclude_keywords=["sponsored", "webinar"],
            cve_cooldown_days=7,
            always_notify_cisa_kev=True,
        )

        assert [i.content_hash for i in to_eval] == ["h1", "h5"]
        assert [i.content_hash for i in suppressed] == ["h4"]


@pytest.mark.asyncio
async def test_rss_fetcher() -> None:
    rss_xml = """<?xml version="1.0" encoding="UTF-8" ?>
    <rss version="2.0"><channel>
      <title>Test Sec Feed</title>
      <item>
        <title>Critical Fortinet Flaw CVE-2026-4444</title>
        <link>https://example.com/fortinet?utm_source=rss</link>
        <description>&lt;p&gt;Actively exploited in the wild.&lt;/p&gt;</description>
        <pubDate>Sun, 06 Dec 2026 12:00:00 GMT</pubDate>
      </item>
    </channel></rss>"""

    transport = httpx.MockTransport(lambda req: httpx.Response(200, text=rss_xml))
    fetcher = RSSFetcher(
        RSSSourceConfig(name="TestFeed", url="https://example.com/feed.xml", credibility_tier=2)
    )
    async with httpx.AsyncClient(transport=transport) as client:
        items = await fetcher.fetch(client)

    assert len(items) == 1
    assert items[0].cve_ids == ["CVE-2026-4444"]
    assert items[0].raw_summary == "Actively exploited in the wild."


@pytest.mark.asyncio
async def test_cisa_kev_fetcher() -> None:
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    payload = {
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-5555",
                "vendorProject": "Acme",
                "product": "Gateway",
                "vulnerabilityName": "Auth Bypass",
                "dateAdded": today,
                "shortDescription": "Authentication bypass in Acme Gateway.",
                "requiredAction": "Apply vendor patch.",
                "dueDate": today,
                "knownRansomwareCampaignUse": "Known",
            }
        ]
    }
    transport = httpx.MockTransport(lambda req: httpx.Response(200, json=payload))
    fetcher = CISAKEVFetcher(CISAKEVConfig(enabled=True, lookback_days=7))
    async with httpx.AsyncClient(transport=transport) as client:
        items = await fetcher.fetch(client)

    assert len(items) == 1
    assert items[0].source_type == "cisa_kev"
    assert items[0].source_credibility_tier == 1
    assert items[0].cve_ids == ["CVE-2026-5555"]


@pytest.mark.asyncio
async def test_nvd_and_ghsa_fetchers() -> None:
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    nvd_payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2026-7777",
                    "published": now_iso,
                    "descriptions": [{"lang": "en", "value": "Remote code execution bug."}],
                    "metrics": {
                        "cvssMetricV31": [
                            {"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}
                        ]
                    },
                }
            },
            {
                "cve": {
                    "id": "CVE-2026-7778",
                    "published": now_iso,
                    "descriptions": [{"lang": "en", "value": "Minor info leak."}],
                    "metrics": {
                        "cvssMetricV31": [
                            {"cvssData": {"baseScore": 4.3, "baseSeverity": "MEDIUM"}}
                        ]
                    },
                }
            },
        ]
    }
    nvd_transport = httpx.MockTransport(lambda req: httpx.Response(200, json=nvd_payload))
    nvd_fetcher = NVDFetcher(NVDConfig(enabled=True, min_cvss=8.0))
    async with httpx.AsyncClient(transport=nvd_transport) as client:
        nvd_items = await nvd_fetcher.fetch(client)

    assert len(nvd_items) == 1
    assert nvd_items[0].cve_ids == ["CVE-2026-7777"]

    ghsa_payload = [
        {
            "ghsa_id": "GHSA-aaaa-bbbb-cccc",
            "cve_id": "CVE-2026-8888",
            "severity": "critical",
            "summary": "Sandbox escape in popular package",
            "description": "Detailed advisory body.",
            "html_url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
            "published_at": now_iso,
        },
        {
            "ghsa_id": "GHSA-dddd-eeee-ffff",
            "cve_id": None,
            "severity": "low",
            "summary": "Low severity issue",
            "description": "Minor.",
            "html_url": "https://github.com/advisories/GHSA-dddd-eeee-ffff",
            "published_at": now_iso,
        },
    ]
    ghsa_transport = httpx.MockTransport(lambda req: httpx.Response(200, json=ghsa_payload))
    ghsa_fetcher = GHSAFetcher(GHSAConfig(enabled=True, severities=["critical", "high"]))
    async with httpx.AsyncClient(transport=ghsa_transport) as client:
        ghsa_items = await ghsa_fetcher.fetch(client)

    assert len(ghsa_items) == 1
    assert ghsa_items[0].cve_ids == ["CVE-2026-8888"]
