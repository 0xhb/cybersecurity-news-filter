"""CLI entrypoint and daemon scheduler for Cybersecurity News Filter."""

from __future__ import annotations

import argparse
import asyncio
import logging
import signal
import sys
from pathlib import Path

import httpx

from src.ai.factory import create_ai_provider
from src.config import Config, load_config
from src.notifier.telegram import TelegramNotifier
from src.pipeline.runner import PipelineRunner
from src.storage.database import Database

logger = logging.getLogger("cybernews")


def setup_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    # Keep noisy HTTP client debug logs quiet unless DEBUG is explicitly requested
    if level.upper() != "DEBUG":
        logging.getLogger("httpx").setLevel(logging.WARNING)
        logging.getLogger("httpcore").setLevel(logging.WARNING)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cybernews",
        description="AI-powered cybersecurity news & CVE filter with Telegram notifications.",
    )
    parser.add_argument(
        "--config",
        default="config.yaml",
        help="Path to YAML configuration file (default: config.yaml)",
    )
    parser.add_argument(
        "--env",
        default=".env",
        help="Path to .env secrets file (default: .env)",
    )

    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--once",
        action="store_true",
        help="Run a single fetch -> evaluate -> notify cycle and exit.",
    )
    mode.add_argument(
        "--daemon",
        action="store_true",
        help="Run continuously on the configured poll_interval_minutes schedule.",
    )
    mode.add_argument(
        "--test-telegram",
        action="store_true",
        help="Send a test message to verify Telegram bot token and chat ID.",
    )
    mode.add_argument(
        "--test-ai",
        action="store_true",
        help="Send a minimal ping to verify active AI provider credentials.",
    )
    mode.add_argument(
        "--web",
        action="store_true",
        help="Start the local CyberFilter Web UI server.",
    )

    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host to bind when running --web (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8080,
        help="Port to bind when running --web (default: 8080)",
    )

    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run the pipeline and print Telegram alerts to stdout without sending or writing DB state.",
    )
    return parser


async def run_test_telegram(config: Config) -> int:
    notifier = TelegramNotifier(
        bot_token=config.secrets.telegram_bot_token,
        chat_id=config.secrets.telegram_chat_id,
        config=config.telegram,
    )
    async with httpx.AsyncClient() as client:
        await notifier.send_test_message(client)
    print("SUCCESS: Test message sent to Telegram chat.")
    return 0


async def run_test_ai(config: Config) -> int:
    provider = create_ai_provider(config)
    async with httpx.AsyncClient() as client:
        reply = await provider.health_check(client)
    print(f"SUCCESS: {config.ai.provider}/{config.ai.model} responded: {reply.strip()}")
    return 0


async def run_daemon(config: Config, *, dry_run: bool = False) -> int:
    stop_event = asyncio.Event()

    def _handle_signal() -> None:
        logger.info("Shutdown signal received; stopping after current cycle...")
        stop_event.set()

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _handle_signal)
        except NotImplementedError:
            # Windows event loop fallback
            signal.signal(sig, lambda *_: stop_event.set())

    interval_sec = config.app.poll_interval_minutes * 60
    logger.info(
        "Starting daemon mode (interval=%d min, provider=%s/%s, dry_run=%s)",
        config.app.poll_interval_minutes,
        config.ai.provider,
        config.ai.model,
        dry_run,
    )

    with Database(config.app.database_path) as db:
        runner = PipelineRunner(config, db)
        while not stop_event.is_set():
            try:
                await runner.run_once(dry_run=dry_run)
            except Exception as exc:
                logger.exception("Unhandled error during pipeline cycle: %s", exc)

            try:
                await asyncio.wait_for(stop_event.wait(), timeout=interval_sec)
            except asyncio.TimeoutError:
                continue

    logger.info("Daemon stopped cleanly.")
    return 0


async def async_main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        config = load_config(Path(args.config), Path(args.env))
    except Exception as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 1

    setup_logging(config.app.log_level)

    try:
        if args.test_telegram:
            return await run_test_telegram(config)

        if args.test_ai:
            return await run_test_ai(config)

        if args.web:
            import uvicorn
            from src.web.app import create_app

            app = create_app(config_path=Path(args.config), env_path=Path(args.env))
            logger.info("Starting CyberFilter Web UI at http://%s:%d", args.host, args.port)
            server = uvicorn.Server(
                uvicorn.Config(app, host=args.host, port=args.port, log_level="info")
            )
            await server.serve()
            return 0

        if args.daemon:
            return await run_daemon(config, dry_run=args.dry_run)

        # Default behavior (or explicit --once): run one cycle and exit
        with Database(config.app.database_path) as db:
            runner = PipelineRunner(config, db)
            stats = await runner.run_once(dry_run=args.dry_run)
            return 0 if not stats.errors else 2
    except Exception as exc:
        logger.error("Fatal error: %s", exc)
        return 1


def cli_main() -> None:
    raise SystemExit(asyncio.run(async_main()))


if __name__ == "__main__":
    cli_main()
