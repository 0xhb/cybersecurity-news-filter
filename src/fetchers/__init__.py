"""Pluggable news and vulnerability source fetchers."""

from src.fetchers.base import BaseFetcher
from src.fetchers.cisa_kev import CISAKEVFetcher
from src.fetchers.ghsa import GHSAFetcher
from src.fetchers.nvd import NVDFetcher
from src.fetchers.rss import RSSFetcher

__all__ = [
    "BaseFetcher",
    "CISAKEVFetcher",
    "GHSAFetcher",
    "NVDFetcher",
    "RSSFetcher",
]
