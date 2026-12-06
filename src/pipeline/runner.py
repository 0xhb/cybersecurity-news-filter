"""End-to-end pipeline orchestrator: Fetch -> Dedup -> AI Evaluate -> Notify."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone

import httpx

from src.ai.base import AIProviderError, BaseAIProvider, build_system_prompt
from src.ai.factory import create_ai_provider
from src.config import Config, FilteringConfig
from src.fetchers.base import BaseFetcher
from src.fetchers.cisa_kev import CISAKEVFetcher
from src.fetchers.ghsa import GHSAFetcher
from src.fetchers.nvd import NVDFetcher
from src.fetchers.rss import RSSFetcher
from src.models import EvaluationResult, ItemStatus, NewsItem, RunStats
from src.notifier.telegram import TelegramNotifier, TelegramNotifierError
from src.pipeline.dedup import filter_and_dedup_items
from src.storage.database import Database

logger = logging.getLogger(__name__)


def should_notify_item(
    item: NewsItem,
    evaluation: EvaluationResult,
    filtering: FilteringConfig,
) -> bool:
    """Deterministic threshold gate deciding whether an evaluated item triggers an alert."""
    if filtering.always_notify_cisa_kev and item.source_type == "cisa_kev":
        return True

    if evaluation.credibility_score < filtering.min_credibility:
        return False

    if evaluation.watchlist_matches and evaluation.importance_score >= filtering.watchlist_min_importance:
        return True

    return evaluation.importance_score >= filtering.min_importance


def build_fetchers(config: Config) -> list[BaseFetcher]:
    """Instantiate all enabled news/vulnerability fetchers from config."""
    fetchers: list[BaseFetcher] = []

    if config.sources.cisa_kev.enabled:
        fetchers.append(CISAKEVFetcher(config.sources.cisa_kev))

    if config.sources.nvd.enabled:
        fetchers.append(
            NVDFetcher(
                config.sources.nvd,
                api_key=config.secrets.nvd_api_key,
                lookback_hours=config.app.max_item_age_hours,
            )
        )

    if config.sources.ghsa.enabled:
        fetchers.append(
            GHSAFetcher(
                config.sources.ghsa,
                github_token=config.secrets.github_token,
            )
        )

    for rss_src in config.sources.rss:
        if rss_src.enabled:
            fetchers.append(RSSFetcher(rss_src))

    return fetchers


class PipelineRunner:
    """Coordinates a full polling, filtering, evaluation, and notification cycle."""

    def __init__(
        self,
        config: Config,
        db: Database,
        *,
        fetchers: list[BaseFetcher] | None = None,
        ai_provider: BaseAIProvider | None = None,
        notifier: TelegramNotifier | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.config = config
        self.db = db
        self.fetchers = fetchers if fetchers is not None else build_fetchers(config)
        self.ai_provider = ai_provider if ai_provider is not None else create_ai_provider(config)
        self.notifier = (
            notifier
            if notifier is not None
            else TelegramNotifier(
                bot_token=config.secrets.telegram_bot_token,
                chat_id=config.secrets.telegram_chat_id,
                config=config.telegram,
            )
        )
        self._external_client = http_client

    async def run_once(self, *, dry_run: bool = False) -> RunStats:
        """Execute a single fetch -> dedup -> evaluate -> notify cycle."""
        stats = RunStats(
            provider=self.config.ai.provider,
            model=self.config.ai.model,
        )

        owns_client = self._external_client is None
        client = (
            self._external_client
            if self._external_client is not None
            else httpx.AsyncClient(timeout=self.config.app.http_timeout_seconds)
        )

        try:
            # 1. Fetch from all enabled sources concurrently with fault isolation
            raw_items = await self._fetch_all(client, stats)
            stats.fetched_count = len(raw_items)
            logger.info("Fetched %d raw items from %d sources", stats.fetched_count, len(self.fetchers))

            # 2. Deduplicate & apply deterministic pre-filters
            to_evaluate, suppressed = filter_and_dedup_items(
                raw_items,
                self.db,
                max_item_age_hours=self.config.app.max_item_age_hours,
                exclude_keywords=self.config.filtering.exclude_keywords,
                cve_cooldown_days=self.config.filtering.cve_cooldown_days,
                always_notify_cisa_kev=self.config.filtering.always_notify_cisa_kev,
            )
            stats.suppressed_count = len(suppressed)
            stats.new_count = len(to_evaluate)

            if not dry_run:
                for item in suppressed:
                    self.db.save_item(item, ItemStatus.SUPPRESSED)
                for item in to_evaluate:
                    self.db.save_item(item, ItemStatus.NEW)

            if not to_evaluate:
                logger.info(
                    "No new items to evaluate (suppressed=%d).", stats.suppressed_count
                )
                return self._finalize(stats, dry_run=dry_run)

            logger.info(
                "Evaluating %d new items in batches of %d using %s/%s",
                len(to_evaluate),
                self.config.ai.batch_size,
                self.config.ai.provider,
                self.config.ai.model,
            )

            # 3. Evaluate in batches via pluggable AI provider
            system_prompt = build_system_prompt(self.config.filtering)
            evaluations_by_hash: dict[str, EvaluationResult] = {}
            batch_size = self.config.ai.batch_size

            for i in range(0, len(to_evaluate), batch_size):
                batch = to_evaluate[i : i + batch_size]
                try:
                    results = await self.ai_provider.evaluate_batch(batch, system_prompt, client)
                    for res in results:
                        evaluations_by_hash[res.item_hash] = res
                except AIProviderError as exc:
                    msg = f"AI batch {i // batch_size + 1} failed: {exc}"
                    logger.error(msg)
                    stats.errors.append(msg)
                    if not dry_run:
                        for item in batch:
                            self.db.update_item_status(item.content_hash, ItemStatus.ERROR)

            stats.evaluated_count = len(evaluations_by_hash)

            # 4. Apply deterministic notification threshold gate
            qualifying: list[tuple[NewsItem, EvaluationResult]] = []
            for item in to_evaluate:
                evaluation = evaluations_by_hash.get(item.content_hash)
                if evaluation is None:
                    continue

                if should_notify_item(item, evaluation, self.config.filtering):
                    qualifying.append((item, evaluation))
                else:
                    stats.filtered_count += 1
                    if not dry_run:
                        self.db.update_item_evaluation(
                            item.content_hash, evaluation, ItemStatus.FILTERED
                        )

            # Sort qualifying alerts by importance descending so critical items arrive first
            qualifying.sort(key=lambda pair: pair[1].importance_score, reverse=True)

            # 5. Deliver Telegram notifications
            if qualifying:
                try:
                    notified_items = await self.notifier.send_alerts(
                        qualifying, client, dry_run=dry_run
                    )
                    stats.notified_count = len(notified_items)
                    if not dry_run:
                        notified_hashes = {it.content_hash for it in notified_items}
                        for item, evaluation in qualifying:
                            if item.content_hash in notified_hashes:
                                self.db.update_item_evaluation(
                                    item.content_hash, evaluation, ItemStatus.NOTIFIED
                                )
                                for cve in item.cve_ids:
                                    self.db.record_notified_cve(cve, item.source_type)
                except TelegramNotifierError as exc:
                    msg = f"Telegram delivery failed: {exc}"
                    logger.error(msg)
                    stats.errors.append(msg)
                    if not dry_run:
                        for item, evaluation in qualifying:
                            self.db.update_item_evaluation(
                                item.content_hash, evaluation, ItemStatus.ERROR
                            )

            logger.info(
                "Cycle complete: fetched=%d new=%d evaluated=%d notified=%d filtered=%d suppressed=%d errors=%d",
                stats.fetched_count,
                stats.new_count,
                stats.evaluated_count,
                stats.notified_count,
                stats.filtered_count,
                stats.suppressed_count,
                len(stats.errors),
            )
            return self._finalize(stats, dry_run=dry_run)
        finally:
            if owns_client:
                await client.aclose()

    async def _fetch_all(
        self, client: httpx.AsyncClient, stats: RunStats
    ) -> list[NewsItem]:
        if not self.fetchers:
            logger.warning("No news sources are enabled in config.yaml.")
            return []

        tasks = [fetcher.fetch(client) for fetcher in self.fetchers]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        all_items: list[NewsItem] = []
        for fetcher, outcome in zip(self.fetchers, results):
            if isinstance(outcome, BaseException):
                msg = f"Fetcher {fetcher.name} failed: {outcome}"
                logger.warning(msg)
                stats.errors.append(msg)
            else:
                all_items.extend(outcome)
        return all_items

    def _finalize(self, stats: RunStats, *, dry_run: bool) -> RunStats:
        stats.finished_at = datetime.now(timezone.utc)
        if not dry_run:
            self.db.record_run(stats)
        return stats
