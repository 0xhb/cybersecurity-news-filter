"""Normalization, CVE extraction, and two-level deduplication helpers."""

from __future__ import annotations

import hashlib
import html
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from src.models import NewsItem
from src.storage.database import Database

CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
HTML_TAG_PATTERN = re.compile(r"<[^>]+>")
WHITESPACE_PATTERN = re.compile(r"\s+")

TRACKING_QUERY_PREFIXES = ("utm_",)
TRACKING_QUERY_KEYS = {"fbclid", "gclid", "mc_cid", "mc_eid", "ref", "source"}


def normalize_url(url: str) -> str:
    """Normalize a URL by stripping tracking query parameters and trailing slashes."""
    url = url.strip()
    if not url:
        return ""
    parsed = urlparse(url)
    clean_query = [
        (k, v)
        for k, v in parse_qsl(parsed.query, keep_blank_values=False)
        if not k.lower().startswith(TRACKING_QUERY_PREFIXES) and k.lower() not in TRACKING_QUERY_KEYS
    ]
    clean_path = parsed.path.rstrip("/") or "/"
    normalized = urlunparse(
        (
            parsed.scheme.lower(),
            parsed.netloc.lower(),
            clean_path,
            "",
            urlencode(sorted(clean_query)),
            "",
        )
    )
    return normalized


def compute_content_hash(url: str, source_name: str, title: str) -> str:
    """Generate a deterministic SHA-256 hash for an item."""
    norm_url = normalize_url(url)
    if norm_url:
        key = norm_url
    else:
        norm_title = WHITESPACE_PATTERN.sub(" ", title.strip().lower())
        key = f"{source_name.strip().lower()}::{norm_title}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def extract_cve_ids(*texts: str) -> list[str]:
    """Extract unique, sorted, uppercase CVE identifiers from one or more strings."""
    found: set[str] = set()
    for text in texts:
        if text:
            for match in CVE_PATTERN.findall(text):
                found.add(match.upper())
    return sorted(found)


def clean_text(raw: str, max_len: int = 1200) -> str:
    """Strip HTML tags, unescape entities, collapse whitespace, and truncate safely."""
    if not raw:
        return ""
    unescaped = html.unescape(raw)
    no_tags = HTML_TAG_PATTERN.sub(" ", unescaped)
    collapsed = WHITESPACE_PATTERN.sub(" ", no_tags).strip()
    if len(collapsed) > max_len:
        return collapsed[: max_len - 3].rstrip() + "..."
    return collapsed


def filter_and_dedup_items(
    items: list[NewsItem],
    db: Database,
    *,
    max_item_age_hours: int,
    exclude_keywords: list[str],
    cve_cooldown_days: int,
    always_notify_cisa_kev: bool,
) -> tuple[list[NewsItem], list[NewsItem]]:
    """Filter out old, excluded, seen, and CVE-cooldown-suppressed items.

    Returns:
        (items_to_evaluate, suppressed_items)
    """
    now = datetime.now(timezone.utc)
    age_cutoff = now - timedelta(hours=max_item_age_hours)
    lower_excludes = [kw.strip().lower() for kw in exclude_keywords if kw.strip()]

    seen_in_batch: set[str] = set()
    to_evaluate: list[NewsItem] = []
    suppressed: list[NewsItem] = []

    for item in items:
        if item.content_hash in seen_in_batch:
            continue
        seen_in_batch.add(item.content_hash)

        pub = item.published_at
        if pub.tzinfo is None:
            pub = pub.replace(tzinfo=timezone.utc)
        if pub < age_cutoff:
            continue

        title_lower = item.title.lower()
        if any(kw in title_lower for kw in lower_excludes):
            continue

        if db.item_exists(item.content_hash):
            continue

        # CVE-level cooldown suppression: if item references CVEs and ALL of them
        # were recently alerted, suppress to prevent cross-source spam.
        if item.cve_ids and cve_cooldown_days > 0:
            all_in_cooldown = all(
                db.is_cve_in_cooldown(
                    cve,
                    cooldown_days=cve_cooldown_days,
                    allow_kev_escalation=always_notify_cisa_kev,
                    incoming_source_type=item.source_type,
                )
                for cve in item.cve_ids
            )
            if all_in_cooldown:
                suppressed.append(item)
                continue

        to_evaluate.append(item)

    return to_evaluate, suppressed
