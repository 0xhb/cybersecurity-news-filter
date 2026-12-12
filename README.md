# Cybersecurity News Filter

A simple, flexible, self-hosted Python application that periodically collects cybersecurity news, CVEs, and advisories, evaluates them for **importance** and **credibility** using a pluggable AI provider (**OpenAI**, **Google Gemini**, **Anthropic Claude**, **DeepSeek**, or any **OpenAI-compatible** endpoint like Ollama/OpenRouter), and sends concise, high-signal alerts to your **Telegram** chat.

## Key Features

- **Multi-Source Ingestion:** Built-in fetchers for **CISA KEV**, **NVD CVE API v2.0**, **GitHub Security Advisories**, and any **RSS/Atom** feed (BleepingComputer, The Hacker News, Krebs on Security, SecurityWeek, Dark Reading, SANS ISC, etc.).
- **Pluggable AI Providers:** Switch between `gemini`, `openai`, `claude`, `deepseek`, or `openai_compatible` by changing two lines in `config.yaml`.
- **Two-Level Noise Suppression:** Deduplicates by normalized URL/hash and suppresses cross-source CVE spam with a configurable cooldown window (while still escalating if a CVE is added to CISA KEV).
- **Custom Watchlist:** Prioritize vulnerabilities affecting your specific tech stack or vendors (e.g., `nginx`, `postgresql`, `fortinet`, `docker`).
- **Highly Independent:** Uses local SQLite storage with zero external database dependencies. Runs via Python CLI, `cron`, `systemd`, or Docker Compose.
- **Safe Testing:** Includes `--test-telegram`, `--test-ai`, and `--dry-run` modes.

## Quickstart (Local Python)

### 1. Prerequisites
- Python 3.11+
- A Telegram bot token and chat ID (see [Telegram Setup](#telegram-setup))
- An API key for one supported AI provider (or a local Ollama server)

### 2. Install
```bash
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows (PowerShell):
.venv\Scripts\Activate.ps1

pip install -e ".[dev]"
```

### 3. Configure
```bash
cp config.example.yaml config.yaml
cp .env.example .env
```
Edit `.env` to add your `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, and your chosen AI provider's API key (e.g. `GEMINI_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, or `DEEPSEEK_API_KEY`).

Edit `config.yaml` to select your `ai.provider`, `ai.model`, `filtering.watchlist`, and enabled sources.

### 4. Verify & Run
```bash
# 1. Verify Telegram bot credentials
python -m src.main --test-telegram

# 2. Verify AI provider credentials
python -m src.main --test-ai

# 3. Dry run (fetches & evaluates real news, prints alerts to stdout without sending or writing DB)
python -m src.main --once --dry-run

# 4. Run one live cycle
python -m src.main --once

# 5. Run continuously in daemon mode
python -m src.main --daemon

# 6. Launch the local Web UI (Light & Dark mode) at http://127.0.0.1:8080
python -m src.main --web
```

## Quickstart (Docker Compose)

```bash
cp config.example.yaml config.yaml
cp .env.example .env
# Edit config.yaml and .env, then:
docker compose up -d --build
docker compose logs -f
```

## Telegram Setup

1. Open Telegram and message `@BotFather`.
2. Send `/newbot`, follow the prompts, and copy the **Bot Token** into `TELEGRAM_BOT_TOKEN` in `.env`.
3. Send any message to your new bot (so it can message you back).
4. Get your numeric Chat ID by messaging `@userinfobot` (or opening `https://api.telegram.org/bot<TOKEN>/getUpdates` in a browser) and put it in `TELEGRAM_CHAT_ID` in `.env`.
5. Verify with `python -m src.main --test-telegram`.

## CLI Reference

| Command | Description |
|---|---|
| `python -m src.main --once` | Run one fetch → evaluate → notify cycle and exit. |
| `python -m src.main --daemon` | Run continuously on `app.poll_interval_minutes`. |
| `python -m src.main --once --dry-run` | Run full pipeline and print alerts without sending or updating SQLite. |
| `python -m src.main --test-telegram` | Send a test message to verify Telegram configuration. |
| `python -m src.main --test-ai` | Send a minimal ping to verify the active AI provider. |
| `python -m src.main --web` | Start the local Web UI dashboard (Light & Dark mode) on `http://127.0.0.1:8080` (`--host`, `--port`). |
| `--config PATH` / `--env PATH` | Override default `config.yaml` and `.env` paths. |

## Documentation

- [Architecture & Pipeline Design](docs/ARCHITECTURE.md)
- [Configuration Reference](docs/CONFIGURATION.md)
- [Extending Fetchers & AI Providers](docs/EXTENDING.md)
- [Deployment Guide (Docker, systemd, cron, Raspberry Pi)](docs/DEPLOYMENT.md)

## Running Tests

```bash
pytest -v
```
