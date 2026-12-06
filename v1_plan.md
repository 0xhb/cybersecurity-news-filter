# Cybersecurity News Filter — v1 Architecture & Implementation Plan

## 1. Vision & Design Principles

**Goal:** Cut through daily cybersecurity noise by automatically collecting vulnerabilities, CVEs, and security news from trusted feeds and APIs, evaluating them for **importance** and **credibility** using a pluggable AI provider, and sending concise, high-signal summaries to a Telegram chat.

### Core Principles
- **Simple & Readable:** Clean modular Python codebase with minimal dependencies, strict data models (`Pydantic`), and zero unnecessary frameworks.
- **Flexible & Pluggable:** Swap AI providers (`openai`, `gemini`, `claude`, `deepseek`, or any OpenAI-compatible endpoint like Ollama/OpenRouter), add/remove news sources, and tune filtering criteria purely through configuration (`config.yaml` + `.env`).
- **Highly Independent:** Self-contained with SQLite for local state, runs identically as a standalone Python process, cron job, or Docker container with no external database or cloud lock-in.
- **Low-Noise & Cost-Aware:** Deterministic deduplication, CVE-level spam suppression, and batched AI evaluation keep both Telegram alerts and LLM API bills lean.

---

## 2. System Architecture

```mermaid
flowchart TD
    Sched["Scheduler (Daemon / --once CLI)"] --> Fetch

    subgraph Fetch["1. Ingestion Layer (Pluggable Fetchers)"]
        RSS["RSS / Atom Fetcher<br/>(BleepingComputer, THN, Krebs, etc.)"]
        KEV["CISA KEV API Fetcher"]
        NVD["NVD CVE API v2 Fetcher"]
        GHSA["GitHub Advisories Fetcher"]
    end

    Fetch --> Norm["2. Normalizer & Pre-Filter<br/>(Canonical NewsItem, CVE regex, URL/Hash Dedup)"]
    Norm --> DB[("SQLite State Store<br/>(items, notified_cves, runs)")]
    DB -- "Unseen items only" --> AI

    subgraph AI["3. AI Evaluation Engine (Pluggable Providers)"]
        Router["Provider Interface<br/>(OpenAI | Gemini | Claude | DeepSeek)"]
        Rubric["Scoring & Filtering<br/>(Importance 1-10, Credibility 1-10,<br/>Watchlist Match, Summary)"]
        Router --> Rubric
    end

    AI --> Gate{"Passes Thresholds?<br/>(Importance, Credibility,<br/>or Watchlist Override)"}
    Gate -- "No" --> StoreSkip["Save as 'filtered' in SQLite"]
    Gate -- "Yes" --> Notify["4. Telegram Notifier<br/>(Formatted Alert + Rate Limit)"]
    Notify --> StoreSent["Save as 'notified' in SQLite"]
```

---

## 3. Component Design

### 3.1 Ingestion Layer (`src/fetchers/`)
All sources implement a single abstract interface:
```python
class BaseFetcher(ABC):
    async def fetch(self) -> list[NewsItem]: ...
```
- **RSS/Atom Fetcher (`rss.py`):** Uses `httpx` + `feedparser` to pull any RSS/Atom feed defined in `config.yaml`. Supports per-feed credibility tier, custom user-agent, and conditional HTTP headers (`ETag` / `Last-Modified`) to be polite and fast.
  - *Default curated feeds:* BleepingComputer, The Hacker News, Krebs on Security, SecurityWeek, Dark Reading, SANS Internet Storm Center, US-CERT/CISA Advisories.
- **CISA KEV Fetcher (`cisa_kev.py`):** Fetches the official CISA Known Exploited Vulnerabilities JSON feed. Every new KEV addition is high-signal by definition.
- **NVD CVE Fetcher (`nvd.py`):** Queries NVD API v2.0 for recently published/modified CVEs (configurable minimum CVSS score, e.g., `>= 7.5`, and optional NVD API key for higher rate limits).
- **GitHub Security Advisories Fetcher (`ghsa.py`):** Queries GitHub's public REST API (`/advisories`) for recent `high` and `critical` reviewed advisories.
- **Fault Isolation:** Each fetcher runs independently with timeouts and error handling—if one feed goes down, the rest of the pipeline continues uninterrupted and logs the error.

### 3.2 Normalization & Deduplication (`src/pipeline/dedup.py`)
Every fetched record is normalized into a `NewsItem` model:
- `content_hash`: SHA-256 of normalized URL (fallback: source + normalized title)
- `source_name`, `source_type`, `source_credibility_tier` (`1` = authoritative/official, `2` = reputable journalism, `3` = community/general)
- `title`, `url`, `published_at`, `raw_summary`
- `cve_ids`: Extracted automatically via regex (`CVE-\d{4}-\d{4,7}`)

**Two-level Deduplication:**
1. **Item-level:** Skip any item whose normalized URL or `content_hash` already exists in SQLite.
2. **CVE-level noise suppression:** If `CVE-2026-12345` was already alerted within a configurable cooldown window (e.g., 7 days), subsequent blog posts about the exact same CVE are either skipped or suppressed unless a major status change occurs (e.g., added to CISA KEV).

### 3.3 Pluggable AI Provider Layer (`src/ai/`)
All providers implement a unified interface:
```python
class BaseAIProvider(ABC):
    async def evaluate_batch(
        self, items: list[NewsItem], system_prompt: str
    ) -> list[EvaluationResult]: ...
```

| Provider Key | Target API | Implementation Notes |
|---|---|---|
| `openai` | OpenAI Responses / Chat Completions API | Native JSON Schema structured output |
| `gemini` | Google Gemini API (`generativelanguage`) | Native JSON response schema |
| `claude` | Anthropic Messages API | Structured JSON / tool-use schema |
| `deepseek` | DeepSeek API (OpenAI-compatible) | Reuses OpenAI-compatible adapter with DeepSeek base URL |
| `openai_compatible` | Any local/proxy endpoint (Ollama, OpenRouter, vLLM) | Configurable `base_url` + optional API key |

> [!TIP]
> Using lightweight direct `httpx` REST adapters (or thin wrappers) avoids pulling in 4 heavy SDK dependency trees, keeps the Docker image tiny, and makes adding a new provider trivial.

**Structured AI Output (`EvaluationResult`):**
For each item in a batch (e.g., 5–10 items per API call to reduce overhead):
- `importance_score` (1–10): Real-world impact (active exploitation, zero-day, RCE/auth bypass, widespread vendor, major breach).
- `credibility_score` (1–10): Grounded in source tier, concrete technical details (CVEs, affected versions, advisories) vs. clickbait/rumors/marketing fluff.
- `category`: `zero_day` | `cve` | `breach` | `malware` | `advisory` | `industry` | `noise`
- `watchlist_matches`: List of matched user watchlist keywords/vendors (if any).
- `summary`: 2–3 concise sentences explaining what happened and what is affected.
- `why_it_matters`: 1 sentence explaining the practical risk or recommended action.
- `should_notify`: Boolean recommendation (verified deterministically against config thresholds).

**Filtering Logic:**
An item is sent to Telegram if:
- `importance_score >= config.filtering.min_importance` **AND** `credibility_score >= config.filtering.min_credibility`, **OR**
- It matches the user's **custom watchlist** and meets a lower `watchlist_min_importance` threshold, **OR**
- (Optional) `always_notify_cisa_kev: true` for newly added CISA KEV entries.

### 3.4 Telegram Notifier (`src/notifier/telegram.py`)
Uses Telegram Bot API (`sendMessage` with `parse_mode=HTML`) directly via `httpx`:
- **Clean, Scannable Message Format:**
  ```text
  🔴 CRITICAL | Zero-Day  [Watchlist: Fortinet]

  Unauthenticated RCE Actively Exploited in FortiOS (CVE-2026-XXXXX)

  📊 Importance: 9/10  |  🛡️ Credibility: 10/10
  🏷️ CVEs: CVE-2026-XXXXX

  📝 Summary:
  Fortinet disclosed a critical out-of-bounds write vulnerability affecting FortiOS 7.x that is being actively exploited in the wild. CISA has added it to the KEV catalog.

  ⚡ Why it matters:
  Exposed management interfaces can be compromised without credentials; apply patch 7.4.x immediately.

  🔗 Source: CISA KEV — Read full advisory
  ```
- **Reliability:** Automatic HTML escaping, 4096-character chunking, rate-limit delay between messages (to respect Telegram's API limits), and retry on transient 429/5xx errors.
- **Modes:** Supports `immediate` (send each qualifying alert right after the poll cycle) and `digest` (combine qualifying items from a cycle into a single summary message when multiple items trigger at once).

### 3.5 Persistence (`src/storage/database.py`)
Lightweight SQLite database (`data/cybernews.db`) with 3 tables:
1. `items`: Stores every fetched item, its hash, CVE IDs, AI evaluation JSON, scores, and status (`new`, `filtered`, `notified`, `error`).
2. `notified_cves`: Tracks `cve_id`, `first_notified_at`, `last_notified_at`, `source_type` to prevent cross-source alert spam.
3. `runs`: Logs each execution cycle (`started_at`, `finished_at`, `fetched_count`, `evaluated_count`, `notified_count`, `errors`, `provider`, `model`) for easy debugging and observability.

### 3.6 Execution & Scheduling (`src/main.py`)
CLI built with standard `argparse` (or `typer`):
- `python -m src.main --once` — Run one full fetch → evaluate → notify cycle and exit (ideal for `cron` or systemd timers).
- `python -m src.main --daemon` — Run continuously on the configured `poll_interval_minutes` schedule with graceful `SIGINT`/`SIGTERM` shutdown.
- `python -m src.main --once --dry-run` — Run the full pipeline including AI evaluation, print formatted Telegram alerts to stdout, and do **not** send to Telegram or mark items as notified.
- `python -m src.main --test-telegram` — Send a test message to verify bot token and chat ID.
- `python -m src.main --test-ai` — Verify active AI provider credentials and structured output parsing.

---

## 4. Proposed Directory Structure

```text
Cybersecurity News Filter/
├── config.example.yaml          # Fully documented sample configuration
├── .env.example                 # Template for API keys & Telegram secrets
├── Dockerfile                   # Slim Python 3.12 container image
├── docker-compose.yml           # One-command self-hosted deployment
├── pyproject.toml               # Dependencies, linter, pytest config
├── README.md                    # Quickstart, overview, CLI usage
├── docs/
│   ├── ARCHITECTURE.md          # Deep-dive into pipeline, DB schema, & design
│   ├── CONFIGURATION.md         # Full reference for config.yaml & .env
│   ├── EXTENDING.md             # Guide to adding new fetchers & AI providers
│   └── DEPLOYMENT.md            # Docker, systemd, cron, & Raspberry Pi setup
├── src/
│   ├── __init__.py
│   ├── main.py                  # CLI entrypoint & daemon scheduler
│   ├── config.py                # Pydantic config loader (YAML + env)
│   ├── models.py                # NewsItem, EvaluationResult, RunStats
│   ├── fetchers/
│   │   ├── base.py              # BaseFetcher ABC
│   │   ├── rss.py               # RSS/Atom feed fetcher
│   │   ├── cisa_kev.py          # CISA KEV JSON fetcher
│   │   ├── nvd.py               # NVD CVE API v2 fetcher
│   │   └── ghsa.py              # GitHub Security Advisories fetcher
│   ├── ai/
│   │   ├── base.py              # BaseAIProvider ABC + prompt builder
│   │   ├── factory.py           # Provider registry / factory
│   │   ├── openai_compat.py     # OpenAI, DeepSeek, Ollama, OpenRouter
│   │   ├── gemini.py            # Google Gemini provider
│   │   └── claude.py            # Anthropic Claude provider
│   ├── pipeline/
│   │   ├── dedup.py             # URL/hash & CVE-level deduplication
│   │   └── runner.py            # Orchestrates fetch -> dedup -> AI -> notify
│   ├── notifier/
│   │   └── telegram.py          # Telegram Bot API client & message formatter
│   └── storage/
│       └── database.py          # SQLite repository & schema migrations
└── tests/
    ├── test_dedup.py
    ├── test_fetchers.py
    ├── test_ai_providers.py
    ├── test_telegram.py
    └── test_pipeline.py
```

---

## 5. Configuration Preview (`config.yaml` & `.env`)

**Secrets (`.env`):**
```env
# Telegram
TELEGRAM_BOT_TOKEN=123456:ABC-DEF...
TELEGRAM_CHAT_ID=987654321

# Active AI Provider Key (only need the one you use)
OPENAI_API_KEY=
GEMINI_API_KEY=
ANTHROPIC_API_KEY=
DEEPSEEK_API_KEY=

# Optional: higher NVD rate limits
NVD_API_KEY=
```

**Behavior (`config.yaml`):**
```yaml
app:
  poll_interval_minutes: 30
  log_level: INFO
  database_path: data/cybernews.db
  max_item_age_hours: 48          # Ignore very old items on first boot

ai:
  provider: gemini                # openai | gemini | claude | deepseek | openai_compatible
  model: gemini-2.5-flash         # Any model supported by the chosen provider
  batch_size: 8                   # Items evaluated per API call
  temperature: 0.1
  timeout_seconds: 60
  # base_url: http://localhost:11434/v1   # Only for openai_compatible

filtering:
  min_importance: 7               # 1-10 scale
  min_credibility: 7              # 1-10 scale
  cve_cooldown_days: 7            # Suppress duplicate alerts for same CVE
  always_notify_cisa_kev: true
  watchlist_min_importance: 5     # Lower bar if item matches your stack
  watchlist:
    - "nginx"
    - "postgresql"
    - "docker"
    - "kubernetes"
    - "fortinet"
    - "openssl"
  exclude_keywords:
    - "webinar"
    - "sponsored"

sources:
  cisa_kev:
    enabled: true
  nvd:
    enabled: true
    min_cvss: 8.0
  ghsa:
    enabled: true
    severities: ["critical", "high"]
  rss:
    - name: "BleepingComputer"
      url: "https://www.bleepingcomputer.com/feed/"
      credibility_tier: 2
      enabled: true
    - name: "The Hacker News"
      url: "https://feeds.feedburner.com/TheHackersNews"
      credibility_tier: 2
      enabled: true
    - name: "Krebs on Security"
      url: "https://krebsonsecurity.com/feed/"
      credibility_tier: 1
      enabled: true
    - name: "SecurityWeek"
      url: "https://www.securityweek.com/feed/"
      credibility_tier: 2
      enabled: true

telegram:
  mode: immediate                 # immediate | digest
  delay_between_messages_sec: 1.0
  disable_web_page_preview: true
```

---

## 6. Documentation Plan

Comprehensive documentation will be written alongside the code:
1. **`README.md`**: Project overview, 5-minute quickstart (local & Docker), Telegram bot setup guide, CLI commands.
2. **`docs/ARCHITECTURE.md`**: Pipeline flow, deduplication rules, AI scoring rubric, SQLite schema, error handling strategy.
3. **`docs/CONFIGURATION.md`**: Exhaustive reference for every `config.yaml` field and `.env` variable, with tuning examples (strict vs. broad).
4. **`docs/EXTENDING.md`**: Step-by-step developer guide for adding new source fetchers (e.g., HTML scrapers, Reddit) and new AI providers.
5. **`docs/DEPLOYMENT.md`**: Running with Docker Compose, Linux `systemd` service, `cron`, and Raspberry Pi tips.

---

## 7. Phased Implementation & Verification Roadmap (v1)

| Phase | Deliverables | Verification |
|---|---|---|
| **Phase 1: Foundation** | `pyproject.toml`, `models.py`, `config.py`, SQLite `database.py`, `config.example.yaml`, `.env.example` | Unit tests for config validation & SQLite CRUD/schema |
| **Phase 2: Fetchers & Dedup** | `RSSFetcher`, `CISAKEVFetcher`, `NVDFetcher`, `GHSAFetcher`, `dedup.py` (URL/hash + CVE suppression) | Unit tests with mocked HTTP fixtures + live smoke test of feed parsing |
| **Phase 3: AI Providers** | `BaseAIProvider`, prompt builder, `openai_compat.py` (OpenAI/DeepSeek/custom), `gemini.py`, `claude.py`, `factory.py` | Unit tests with mocked JSON responses, malformed JSON recovery, and batch splitting |
| **Phase 4: Notifier & Pipeline** | `telegram.py` (formatter, escaping, rate limiting, immediate/digest), `runner.py`, `main.py` CLI (`--once`, `--daemon`, `--dry-run`, `--test-*`) | End-to-end pipeline test with mocked AI + Telegram; `--dry-run` verification |
| **Phase 5: Packaging & Docs** | `Dockerfile`, `docker-compose.yml`, `README.md`, and full `docs/` suite | `pytest` full suite pass + Docker image build verification |

---

## 8. Planned v2+ Enhancements (Out of Scope for v1)
- Interactive Telegram bot commands (`/status`, `/pause`, `/watchlist add ...`, `/provider gemini`).
- Direct HTML/Playwright scrapers for sources without RSS feeds.
- Lightweight local Web UI to browse filtered-out articles, inspect AI reasoning, and tune thresholds.
- Additional notification channels (Discord, Slack, Email, ntfy).

---

### Ready for Your Review
Please review this plan and let me know:
1. Does the architecture, scoring logic, and configuration structure match what you envision?
2. Are there any specific news sources, feeds, or Telegram formatting details you want added or changed before we begin Phase 1?
3. Once you approve, I will start implementing Phase 1 through Phase 5 with full tests and documentation.
