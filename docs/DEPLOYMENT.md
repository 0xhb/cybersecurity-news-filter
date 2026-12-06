# Deployment Guide

Cybersecurity News Filter is fully self-contained and runs anywhere Python 3.11+ or Docker is available.

---

## Option 1: Docker Compose (Recommended)

1. Copy and edit your configuration files:
   ```bash
   cp config.example.yaml config.yaml
   cp .env.example .env
   ```
2. Build and start the container in detached mode:
   ```bash
   docker compose up -d --build
   ```
3. Check logs:
   ```bash
   docker compose logs -f
   ```
4. Run one-off diagnostics inside the container:
   ```bash
   docker compose run --rm cybernews-filter --test-telegram --config /app/config.yaml
   docker compose run --rm cybernews-filter --test-ai --config /app/config.yaml
   docker compose run --rm cybernews-filter --once --dry-run --config /app/config.yaml
   ```

SQLite data is persisted on the host in `./data/cybernews.db`.

---

## Option 2: Linux `systemd` Service (VPS / Raspberry Pi)

1. Install in `/opt/cybernews`:
   ```bash
   cd /opt/cybernews
   python3 -m venv .venv
   .venv/bin/pip install .
   ```
2. Create `/etc/systemd/system/cybernews.service`:
   ```ini
   [Unit]
   Description=Cybersecurity News Filter
   After=network-online.target
   Wants=network-online.target

   [Service]
   Type=simple
   WorkingDirectory=/opt/cybernews
   ExecStart=/opt/cybernews/.venv/bin/python -m src.main --daemon --config /opt/cybernews/config.yaml --env /opt/cybernews/.env
   Restart=on-failure
   RestartSec=30

   [Install]
   WantedBy=multi-user.target
   ```
3. Enable and start:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now cybernews
   sudo journalctl -u cybernews -f
   ```

---

## Option 3: `cron` (Zero Idle Memory)

Run `--once` every 30 minutes via `crontab -e`:
```cron
*/30 * * * * cd /opt/cybernews && /opt/cybernews/.venv/bin/python -m src.main --once >> /opt/cybernews/data/cron.log 2>&1
```

---

## Option 4: Windows Task Scheduler

Create a scheduled task running every 30 minutes:
- **Program:** `D:\Projects\Cybersecurity News Filter\.venv\Scripts\python.exe`
- **Arguments:** `-m src.main --once`
- **Start in:** `D:\Projects\Cybersecurity News Filter`
