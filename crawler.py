"""
crawler.py – Requests + BeautifulSoup4 web crawler.

Crawls a validated target URL to a configurable depth, collecting:
  - All reachable page URLs
  - HTML forms (action, method, input fields)
  - Query-string parameters

Duplicate requests are prevented via a visited_urls set.
"""
from __future__ import annotations

import logging
from collections import deque
from typing import Any
from urllib.parse import urljoin, urlparse, parse_qs

import requests
from bs4 import BeautifulSoup

from config import MAX_CRAWL_DEPTH, MAX_URLS, REQUEST_TIMEOUT

logger = logging.getLogger(__name__)


class CrawlResult:
    """Container returned by :func:`crawl`."""

    def __init__(self) -> None:
        self.visited_urls: set[str] = set()
        self.forms: list[dict[str, Any]] = []
        self.links: list[str] = []
        self.query_params: dict[str, list[str]] = {}  # url -> [param names]


def _same_host(base: str, url: str) -> bool:
    return urlparse(base).netloc == urlparse(url).netloc


def _extract_forms(page_url: str, soup: BeautifulSoup) -> list[dict[str, Any]]:
    """Return a list of form descriptors found in *soup*."""
    forms: list[dict[str, Any]] = []
    for form in soup.find_all("form"):
        action = form.get("action", "")
        action_url = urljoin(page_url, action) if action else page_url
        method = form.get("method", "get").upper()
        inputs: list[dict[str, str]] = []
        for tag in form.find_all(["input", "textarea", "select"]):
            name = tag.get("name")
            if name:
                inputs.append(
                    {
                        "name": name,
                        "type": tag.get("type", "text"),
                        "value": tag.get("value", ""),
                    }
                )
        forms.append(
            {
                "page_url": page_url,
                "action": action_url,
                "method": method,
                "inputs": inputs,
            }
        )
    return forms


def crawl(
    start_url: str,
    *,
    session: requests.Session | None = None,
    max_depth: int = MAX_CRAWL_DEPTH,
    max_urls: int = MAX_URLS,
    timeout: int = REQUEST_TIMEOUT,
) -> CrawlResult:
    """
    BFS crawl starting at *start_url*.

    Parameters
    ----------
    start_url:  Validated, normalised target URL.
    session:    Optional pre-configured requests.Session (useful for auth).
    max_depth:  Maximum link-follow depth (default from config).
    max_urls:   Hard cap on URLs visited (default from config).
    timeout:    Per-request timeout in seconds.

    Returns
    -------
    CrawlResult populated with discovered URLs, forms, and query params.
    """
    sess = session or requests.Session()
    sess.headers.update({"User-Agent": "WebGuard-Crawler/1.0 (academic lab)"})

    result = CrawlResult()
    queue: deque[tuple[str, int]] = deque([(start_url, 0)])

    while queue and len(result.visited_urls) < max_urls:
        current_url, depth = queue.popleft()

        if current_url in result.visited_urls:
            continue
        if not _same_host(start_url, current_url):
            continue
        if depth > max_depth:
            continue

        try:
            resp = sess.get(current_url, timeout=timeout, allow_redirects=True)
        except requests.RequestException as exc:
            logger.debug("Skipping %s – %s", current_url, exc)
            continue

        result.visited_urls.add(current_url)
        result.links.append(current_url)

        # Collect query parameters
        qs = parse_qs(urlparse(current_url).query)
        if qs:
            result.query_params[current_url] = list(qs.keys())

        # Only parse HTML responses
        content_type = resp.headers.get("Content-Type", "")
        if "html" not in content_type:
            continue

        soup = BeautifulSoup(resp.text, "html.parser")

        # Extract forms on this page
        result.forms.extend(_extract_forms(current_url, soup))

        # Enqueue child links
        if depth < max_depth:
            for a_tag in soup.find_all("a", href=True):
                href = a_tag["href"]
                next_url = urljoin(current_url, href).split("#")[0].rstrip("/")
                if next_url not in result.visited_urls and _same_host(
                    start_url, next_url
                ):
                    queue.append((next_url, depth + 1))

    logger.info(
        "Crawl finished: %d URLs, %d forms.", len(result.visited_urls), len(result.forms)
    )
    return result
