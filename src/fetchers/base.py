"""Base interface for all news and vulnerability source fetchers."""

from __future__ import annotations

from abc import ABC, abstractmethod

import httpx

from src.models import NewsItem


class BaseFetcher(ABC):
    """Abstract base class for pluggable ingestion adapters."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Human-readable identifier for logging and error attribution."""

    @abstractmethod
    async def fetch(self, client: httpx.AsyncClient) -> list[NewsItem]:
        """Fetch and normalize items from the upstream source."""
