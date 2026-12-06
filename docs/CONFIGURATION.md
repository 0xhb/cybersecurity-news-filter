# Configuration Reference

Configuration is split into two files:
- **`.env`**: Secrets and API keys (never commit to git).
- **`config.yaml`**: Behavioral settings, sources, AI model, and filtering thresholds.

---

## Environment Variables (`.env`)

| Variable | Required | Description |
|---|---|---|
| `TELEGRAM_BOT_TOKEN` | Yes (live runs) | Bot token from `@BotFather`. |
| `TELEGRAM_CHAT_ID` | Yes (live runs) | Numeric user, group, or channel chat ID. |
| `GEMINI_API_KEY` | If `provider: gemini` | Google AI Studio / Gemini API key. |
| `OPENAI_API_KEY` | If `provider: openai` | OpenAI API key. |
| `ANTHROPIC_API_KEY` | If `provider: claude` | Anthropic API key. |
| `DEEPSEEK_API_KEY` | If `provider: deepseek` | DeepSeek API key. |
| `OPENAI_COMPAT_API_KEY` | Optional | Bearer token for `openai_compatible` endpoints (leave blank for local Ollama). |
| `NVD_API_KEY` | Optional | Increases NVD rate limit from 5 to 50 req / 30s. |
| `GITHUB_TOKEN` | Optional | Increases GitHub Advisory API rate limits. |

---

## `config.yaml` Sections

### `app`
- `poll_interval_minutes` (int, default `30`): Interval between cycles in `--daemon` mode.
- `log_level` (`DEBUG | INFO | WARNING | ERROR`, default `INFO`): Logging verbosity.
- `database_path` (str, default `data/cybernews.db`): Path to the SQLite file.
- `max_item_age_hours` (int, default `48`): Ignore articles older than this window.
- `http_timeout_seconds` (float, default `25.0`): Per-request timeout for news fetchers.

### `ai`
- `provider`: `openai` | `gemini` | `claude` | `deepseek` | `openai_compatible`.
- `model`: Provider model identifier. Examples:
  - Gemini: `gemini-2.5-flash` (fast, low-cost) or `gemini-2.5-pro`
  - OpenAI: `gpt-4o-mini` or `gpt-4.1-mini`
  - Claude: `claude-3-5-haiku-latest` or `claude-sonnet-4-20250514`
  - DeepSeek: `deepseek-chat`
  - Ollama (`openai_compatible`): `llama3.1:8b` with `base_url: http://localhost:11434/v1`
- `batch_size` (int, `1–50`, default `8`): Number of news items evaluated per API call.
- `temperature` (float, `0.0–2.0`, default `0.1`): Keep low for consistent structured JSON.
- `timeout_seconds` (float, default `60.0`): LLM request timeout.
- `max_retries` (int, default `3`): Retries with exponential backoff on HTTP 429/5xx.
- `base_url` (str, optional): Required when `provider: openai_compatible`.

### `filtering`
- `min_importance` (`1–10`, default `7`): Minimum importance score to notify.
- `min_credibility` (`1–10`, default `7`): Minimum credibility score to notify.
- `cve_cooldown_days` (int, default `7`): Suppress duplicate alerts for the same CVE across sources (`0` disables suppression).
- `always_notify_cisa_kev` (bool, default `true`): Always alert on newly added CISA KEV vulnerabilities.
- `watchlist_min_importance` (`1–10`, default `5`): Lower importance bar when an item matches your `watchlist`.
- `watchlist` (list of strings): Vendors, software, or keywords important to your environment.
- `exclude_keywords` (list of strings): Case-insensitive title substrings skipped before AI evaluation.

### `sources`
- `cisa_kev`: `{ enabled: true, lookback_days: 7 }`
- `nvd`: `{ enabled: true, min_cvss: 8.0, max_results: 50 }`
- `ghsa`: `{ enabled: true, severities: ["critical", "high"], max_results: 30 }`
- `rss`: List of `{ name, url, credibility_tier (1-3), enabled }`.

### `telegram`
- `mode`: `immediate` (one message per alert) or `digest` (combine multiple alerts per cycle into one message).
- `delay_between_messages_sec` (float, default `1.0`): Pause between messages.
- `disable_web_page_preview` (bool, default `true`): Hides large link preview cards.

---

## Tuning Profiles

- **Strict (Emergency-Only):** `min_importance: 8`, `min_credibility: 8`, `nvd.min_cvss: 9.0`, `telegram.mode: immediate`.
- **Balanced (Default):** `min_importance: 7`, `min_credibility: 7`, `watchlist_min_importance: 5`, `always_notify_cisa_kev: true`.
- **Broad Digest:** `min_importance: 6`, `min_credibility: 6`, `poll_interval_minutes: 240`, `telegram.mode: digest`.
