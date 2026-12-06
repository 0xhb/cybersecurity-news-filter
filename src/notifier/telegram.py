"""Telegram Bot API client and HTML alert formatter."""

from __future__ import annotations

import asyncio
import html
import logging

import httpx

from src.config import TelegramConfig
from src.models import EvaluationResult, NewsItem

logger = logging.getLogger(__name__)

TELEGRAM_API_BASE = "https://api.telegram.org"
MAX_MESSAGE_LENGTH = 4000

CATEGORY_LABELS = {
    "zero_day": "Zero-Day",
    "cve": "CVE",
    "breach": "Breach",
    "malware": "Malware",
    "advisory": "Advisory",
    "industry": "Industry",
    "noise": "Noise",
}


class TelegramNotifierError(RuntimeError):
    """Raised when sending a Telegram message fails."""


def _severity_badge(importance: int) -> str:
    if importance >= 9:
        return "🔴 CRITICAL"
    if importance >= 7:
        return "🟠 HIGH"
    if importance >= 5:
        return "🟡 MEDIUM"
    return "🔵 INFO"


def format_alert_html(item: NewsItem, evaluation: EvaluationResult) -> str:
    """Format a single evaluated NewsItem into a clean Telegram HTML message."""
    badge = _severity_badge(evaluation.importance_score)
    cat_label = CATEGORY_LABELS.get(evaluation.category, evaluation.category.title())

    header = f"<b>{badge} | {html.escape(cat_label)}</b>"
    if evaluation.watchlist_matches:
        tags = ", ".join(html.escape(m) for m in evaluation.watchlist_matches)
        header += f"  <code>[Watchlist: {tags}]</code>"

    lines = [
        header,
        "",
        f"<b>{html.escape(item.title)}</b>",
        "",
        (
            f"📊 <b>Importance:</b> {evaluation.importance_score}/10  |  "
            f"🛡️ <b>Credibility:</b> {evaluation.credibility_score}/10"
        ),
    ]

    if item.cve_ids:
        cve_str = ", ".join(html.escape(c) for c in item.cve_ids[:6])
        if len(item.cve_ids) > 6:
            cve_str += f" (+{len(item.cve_ids) - 6} more)"
        lines.append(f"🏷️ <b>CVEs:</b> <code>{cve_str}</code>")

    lines.extend(
        [
            "",
            f"📝 <b>Summary:</b>\n{html.escape(evaluation.summary)}",
            "",
            f"⚡ <b>Why it matters:</b>\n{html.escape(evaluation.why_it_matters)}",
        ]
    )

    source_escaped = html.escape(item.source_name)
    if item.url:
        url_escaped = html.escape(item.url, quote=True)
        lines.extend(["", f'🔗 <b>Source:</b> {source_escaped} — <a href="{url_escaped}">Read full details</a>'])
    else:
        lines.extend(["", f"🔗 <b>Source:</b> {source_escaped}"])

    return "\n".join(lines)


def format_digest_html(entries: list[tuple[NewsItem, EvaluationResult]]) -> str:
    """Combine multiple qualifying alerts into a single Telegram digest message."""
    header = f"🛡️ <b>Cybersecurity News Digest ({len(entries)} alerts)</b>\n"
    sections: list[str] = [header]

    for idx, (item, evaluation) in enumerate(entries, start=1):
        badge = _severity_badge(evaluation.importance_score)
        cat_label = CATEGORY_LABELS.get(evaluation.category, evaluation.category.title())
        watchlist_suffix = ""
        if evaluation.watchlist_matches:
            tags = ", ".join(html.escape(m) for m in evaluation.watchlist_matches)
            watchlist_suffix = f" <code>[{tags}]</code>"

        block = [
            f"<b>{idx}. {badge} | {html.escape(cat_label)}</b>{watchlist_suffix}",
            f"<b>{html.escape(item.title)}</b>",
            f"📊 {evaluation.importance_score}/10 | 🛡️ {evaluation.credibility_score}/10"
            + (f" | <code>{', '.join(html.escape(c) for c in item.cve_ids[:3])}</code>" if item.cve_ids else ""),
            html.escape(evaluation.summary),
            f"⚡ <i>{html.escape(evaluation.why_it_matters)}</i>",
        ]
        if item.url:
            url_escaped = html.escape(item.url, quote=True)
            block.append(f'🔗 <a href="{url_escaped}">{html.escape(item.source_name)}</a>')
        else:
            block.append(f"🔗 {html.escape(item.source_name)}")

        sections.append("\n".join(block))

    return "\n\n━━━━━━━━━━━━━━━\n\n".join(sections)


def split_telegram_message(text: str, max_len: int = MAX_MESSAGE_LENGTH) -> list[str]:
    """Split a long Telegram message on newline boundaries to stay under API limits."""
    if len(text) <= max_len:
        return [text]

    chunks: list[str] = []
    current: list[str] = []
    current_len = 0

    for line in text.splitlines(keepends=True):
        if current_len + len(line) > max_len and current:
            chunks.append("".join(current).rstrip())
            current = []
            current_len = 0
        if len(line) > max_len:
            # Hard-split an unusually long single line
            for i in range(0, len(line), max_len):
                chunks.append(line[i : i + max_len])
        else:
            current.append(line)
            current_len += len(line)

    if current:
        chunks.append("".join(current).rstrip())

    return chunks


class TelegramNotifier:
    """Sends formatted cybersecurity alerts to a Telegram chat via Bot API."""

    def __init__(
        self,
        bot_token: str,
        chat_id: str,
        config: TelegramConfig,
    ) -> None:
        self._bot_token = bot_token
        self._chat_id = chat_id
        self._config = config

    def _validate_credentials(self) -> None:
        if not self._bot_token or not self._chat_id:
            raise TelegramNotifierError(
                "Missing TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID in .env"
            )
        if ":" not in self._bot_token:
            raise TelegramNotifierError(
                "Invalid TELEGRAM_BOT_TOKEN format: expected '<bot_id>:<secret>' "
                "(copy the full token from @BotFather including the colon)."
            )

    async def send_text(self, text: str, client: httpx.AsyncClient) -> None:
        """Send an HTML-formatted message, chunking and retrying on rate limits."""
        self._validate_credentials()
        url = f"{TELEGRAM_API_BASE}/bot{self._bot_token}/sendMessage"
        chunks = split_telegram_message(text)

        for idx, chunk in enumerate(chunks):
            payload = {
                "chat_id": self._chat_id,
                "text": chunk,
                "parse_mode": "HTML",
                "disable_web_page_preview": self._config.disable_web_page_preview,
            }
            await self._post_with_retry(url, payload, client)
            if idx < len(chunks) - 1 and self._config.delay_between_messages_sec > 0:
                await asyncio.sleep(self._config.delay_between_messages_sec)

    async def _post_with_retry(
        self,
        url: str,
        payload: dict[str, object],
        client: httpx.AsyncClient,
        max_attempts: int = 3,
    ) -> None:
        for attempt in range(1, max_attempts + 1):
            response = await client.post(url, json=payload, timeout=30.0)
            if response.status_code == 200:
                data = response.json()
                if data.get("ok"):
                    return
                raise TelegramNotifierError(f"Telegram API error: {data}")

            if response.status_code == 429 and attempt < max_attempts:
                retry_after = 2.0
                try:
                    retry_after = float(
                        response.json().get("parameters", {}).get("retry_after", 2.0)
                    )
                except Exception:
                    pass
                logger.warning("Telegram rate limited; sleeping %.1fs", retry_after)
                await asyncio.sleep(retry_after)
                continue

            if response.status_code >= 500 and attempt < max_attempts:
                await asyncio.sleep(2.0 ** (attempt - 1))
                continue

            raise TelegramNotifierError(
                f"Telegram HTTP {response.status_code}: {response.text[:300]}"
            )

    async def send_alerts(
        self,
        entries: list[tuple[NewsItem, EvaluationResult]],
        client: httpx.AsyncClient,
        *,
        dry_run: bool = False,
    ) -> list[NewsItem]:
        """Deliver qualifying alerts according to configured mode (immediate or digest).

        Returns the list of NewsItems that were successfully notified.
        """
        if not entries:
            return []

        notified: list[NewsItem] = []

        if self._config.mode == "digest" and len(entries) > 1:
            message = format_digest_html(entries)
            if dry_run:
                print("\n--- [DRY-RUN TELEGRAM DIGEST] ---")
                print(message)
                print("---------------------------------\n")
                return [item for item, _ in entries]
            await self.send_text(message, client)
            return [item for item, _ in entries]

        for idx, (item, evaluation) in enumerate(entries):
            message = format_alert_html(item, evaluation)
            if dry_run:
                print(f"\n--- [DRY-RUN TELEGRAM ALERT {idx + 1}/{len(entries)}] ---")
                print(message)
                print("------------------------------------------\n")
                notified.append(item)
                continue

            await self.send_text(message, client)
            notified.append(item)
            if idx < len(entries) - 1 and self._config.delay_between_messages_sec > 0:
                await asyncio.sleep(self._config.delay_between_messages_sec)

        return notified

    async def send_test_message(self, client: httpx.AsyncClient) -> None:
        """Send a confirmation message to verify Telegram bot credentials."""
        text = (
            "✅ <b>Cybersecurity News Filter</b>\n\n"
            "Telegram connection verified! You will receive high-signal "
            "cybersecurity alerts and CVE summaries in this chat."
        )
        await self.send_text(text, client)
