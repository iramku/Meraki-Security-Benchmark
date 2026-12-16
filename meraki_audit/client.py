"""GET-only Meraki Dashboard API client.

Every call returns a Fetch. An API error, timeout or incomplete pagination is
never ok and never carries partial data.
"""

import re
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

import requests
from urllib3.exceptions import LocationParseError
from urllib3.util import parse_url

BASE_URL = "https://api.meraki.com/api/v1"
TIMEOUT_SECONDS = 30
MAX_ATTEMPTS = 6
MAX_RETRY_AFTER_SECONDS = 60
MAX_REDIRECTS = 3
REDIRECT_STATUSES = (301, 302, 303, 307, 308)

UNSUPPORTED = "unsupported"
# Matched against the `errors` strings of a 400 body. "not supported by this network" is the
# observed Meraki wording for a feature the MX license or model lacks; the license phrases
# cover messages that name the license instead.
_UNSUPPORTED_MESSAGE = re.compile(
    r"not supported by this (network|device)|unlicensed|not licensed|requires? .{0,40}license",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Fetch:
    data: Any
    ok: bool
    http_status: int | None
    error: str
    reason: str = ""  # classification of a failure; a fixed value, never response text


def _failed(http_status: int | None, error: str, reason: str = "") -> Fetch:
    return Fetch(data=None, ok=False, http_status=http_status, error=error, reason=reason)


def _classify(resp) -> str:
    if resp.status_code != 400:
        return ""
    try:
        body = resp.json()
    except ValueError:
        return ""
    errors = body.get("errors") if isinstance(body, dict) else None
    if not isinstance(errors, list):
        return ""
    if any(isinstance(e, str) and _UNSUPPORTED_MESSAGE.search(e) for e in errors):
        return UNSUPPORTED
    return ""


def _is_meraki_host(host: str | None) -> bool:
    host = (host or "").lower()
    return host == "meraki.com" or host.endswith(".meraki.com")


def _is_meraki_url(url: str) -> bool:
    """True only if the URL may be sent the API key."""
    # urllib and urllib3 split "evil.example\\@api.meraki.com" differently, so reject anything
    # ambiguous, then check again with urllib3, which is the parser that connects.
    if "\\" in url:
        return False
    try:
        parts = urlsplit(url)
        if parts.scheme != "https" or not re.fullmatch(r"[A-Za-z0-9.-]+(:443)?", parts.netloc):
            return False
        prepared = parse_url(requests.Request("GET", url).prepare().url)
    except (ValueError, requests.RequestException, LocationParseError):
        return False
    return (
        _is_meraki_host(parts.hostname)
        and prepared.scheme == "https"
        and prepared.auth is None
        and prepared.port in (None, 443)
        and _is_meraki_host(prepared.host)
    )


def _retry_after(resp) -> int:
    try:
        return min(max(int(resp.headers.get("Retry-After", 1)), 0), MAX_RETRY_AFTER_SECONDS)
    except ValueError:
        return 1


class MerakiClient:
    def __init__(self, api_key: str, session=None, sleep=time.sleep):
        # An unusable key is not raised: header-validation exceptions quote the value, and one
        # bad line must not abort a multi-org run. Every call reports it instead.
        valid = isinstance(api_key, str) and re.fullmatch(r"[\x21-\x7e]+", api_key)
        self._api_key = api_key if valid else None
        self.session = session if session is not None else requests.Session()
        self.sleep = sleep

    def get(self, path: str, params=None) -> Fetch:
        return self._request(BASE_URL + path, params)[0]

    def get_all(self, path: str, params=None) -> Fetch:
        items: list = []
        url = BASE_URL + path
        seen = set()
        while True:
            seen.add(url)
            fetch, next_url = self._request(url, params)
            if not fetch.ok:
                return fetch
            if not isinstance(fetch.data, list):
                return _failed(fetch.http_status, "expected a JSON list")
            items.extend(fetch.data)
            if not next_url:
                return Fetch(data=items, ok=True, http_status=fetch.http_status, error="")
            if next_url in seen:
                return _failed(fetch.http_status, "pagination repeated a page link")
            if not _is_meraki_url(next_url):
                return _failed(fetch.http_status, "pagination link is not an https meraki.com URL")
            url = next_url
            params = None  # the next link already carries the query string

    def _request(self, url: str, params) -> tuple[Fetch, str | None]:
        if self._api_key is None:
            return _failed(None, "API key is not printable ASCII"), None
        for _ in range(MAX_REDIRECTS + 1):
            try:
                resp = self._send(url, params)
            except requests.RequestException as exc:
                # Exception text can echo request details; report the type only.
                return _failed(None, type(exc).__name__), None
            if resp.status_code not in REDIRECT_STATUSES:
                break
            # Redirects are followed by hand: requests would forward the API key header.
            location = resp.headers.get("Location")
            try:
                target = urljoin(url, location) if location else ""
            except ValueError:
                target = ""
            if not _is_meraki_url(target):
                return _failed(resp.status_code, "redirect is not to an https meraki.com URL"), None
            url = target
            params = None  # the Location already carries the query string
        else:
            return _failed(resp.status_code, "too many redirects"), None
        status = resp.status_code
        if status != 200:
            # The response body is not included: it is untrusted and may echo the key.
            return _failed(status, f"HTTP {status}", _classify(resp)), None
        try:
            data = resp.json()
        except ValueError:
            return _failed(status, "response was not valid JSON"), None
        fetch = Fetch(data=data, ok=True, http_status=status, error="")
        return fetch, resp.links.get("next", {}).get("url")

    def _send(self, url: str, params):
        for attempt in range(1, MAX_ATTEMPTS + 1):
            resp = self.session.get(
                url,
                headers={"X-Cisco-Meraki-API-Key": self._api_key},
                params=params,
                timeout=TIMEOUT_SECONDS,
                allow_redirects=False,
            )
            if resp.status_code != 429:
                break
            if attempt < MAX_ATTEMPTS:
                self.sleep(_retry_after(resp))
        return resp
