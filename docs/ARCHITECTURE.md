# Architecture & Design

## High-Level Pipeline

Each execution cycle (`PipelineRunner.run_once`) runs 5 deterministic, fault-isolated stages:

```mermaid
flowchart LR
    A[1. Fetchers<br/>RSS / CISA KEV / NVD / GHSA] --> B[2. Dedup & Pre-Filter<br/>Age, Keywords, URL Hash, CVE Cooldown]
    B --> C[3. Batched AI Evaluation<br/>Importance, Credibility, Summary]
    C --> D[4. Deterministic Gate<br/>Thresholds, Watchlist, KEV Override]
    D --> E[5. Telegram Notifier<br/>Immediate or Digest]
```

### Stage 1 — Fault-Isolated Concurrent Ingestion (`src/fetchers/`)
All enabled fetchers execute concurrently using `asyncio.gather(..., return_exceptions=True)`. If an upstream feed times out or returns HTTP 5xx, the error is recorded in `RunStats.errors` and logged, while all healthy sources continue normally.

Every fetcher normalizes its output into a canonical `NewsItem`:
- `content_hash`: Deterministic SHA-256 of the normalized URL (tracking parameters like `utm_*`, `fbclid`, `gclid` are stripped).
- `source_credibility_tier`: `1` (authoritative/official), `2` (reputable security journalism), `3` (general/community).
- `cve_ids`: Automatically extracted via regex (`CVE-\d{4}-\d{4,7}`).

### Stage 2 — Two-Level Deduplication & Pre-Filtering (`src/pipeline/dedup.py`)
Before spending any LLM tokens:
1. **Batch deduplication:** Duplicate hashes within the same cycle are collapsed.
2. **Age cutoff:** Items older than `app.max_item_age_hours` are ignored (prevents an alert flood on first startup).
3. **Keyword exclusions:** Titles matching `filtering.exclude_keywords` (e.g., `"webinar"`, `"sponsored"`) are dropped immediately.
4. **SQLite seen-check:** Items whose `content_hash` already exists in `items` are skipped.
5. **CVE cooldown suppression:** If an item references CVEs and **all** of them were already alerted within `filtering.cve_cooldown_days`, the item is marked `suppressed` to avoid receiving 5 Telegram messages from 5 different blogs about the same CVE.
   - **CISA KEV Escalation Exception:** If a CVE was previously alerted from an RSS/NVD source and is later added to CISA KEV (with `always_notify_cisa_kev: true`), the cooldown is bypassed once so you are immediately alerted that active exploitation is confirmed.

### Stage 3 — Batched Pluggable AI Evaluation (`src/ai/`)
Unseen items are grouped into batches of `ai.batch_size` (default `8`) and sent to the configured `BaseAIProvider`. Each provider uses direct `httpx` REST requests with exponential-backoff retries on HTTP 429/5xx and returns a strict JSON schema validated by Pydantic (`EvaluationResult`):
- `importance_score` (1–10)
- `credibility_score` (1–10)
- `category` (`zero_day`, `cve`, `breach`, `malware`, `advisory`, `industry`, `noise`)
- `watchlist_matches`
- `summary` & `why_it_matters`

### Stage 4 — Deterministic Notification Gate (`should_notify_item`)
Rather than trusting the LLM's boolean blindly, Python enforces your exact numeric rules from `config.yaml`:
1. If `always_notify_cisa_kev` is `true` and `source_type == "cisa_kev"` → **Notify**.
2. If `credibility_score < min_credibility` → **Filter out**.
3. If `watchlist_matches` is non-empty and `importance_score >= watchlist_min_importance` → **Notify**.
4. Otherwise, if `importance_score >= min_importance` → **Notify**.

Qualifying alerts are sorted by `importance_score` descending so the most critical items arrive first.

### Stage 5 — Telegram Delivery (`src/notifier/telegram.py`)
Messages are HTML-escaped, formatted with severity badges, split cleanly at 4,000-character boundaries if needed, and sent with configurable inter-message delays and automatic 429 `retry_after` handling.

---

## SQLite Database Schema (`src/storage/database.py`)

WAL mode is enabled for crash resilience. Three tables store all state:

1. **`items`**: Stores every ingested item (`content_hash` PK, metadata, `status`, `importance_score`, `credibility_score`, `category`, full `evaluation_json`, timestamps).
2. **`notified_cves`**: Tracks `cve_id`, `first_notified_at`, `last_notified_at`, and `source_type` for cross-source spam suppression and KEV escalation.
3. **`runs`**: Records telemetry for every cycle (`started_at`, `finished_at`, counts, `errors_json`, `provider`, `model`).
