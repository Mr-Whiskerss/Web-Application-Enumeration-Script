"""
HTTP Session Management

Handles HTTP requests with rate limiting, authentication, and error handling.
"""

import time
import logging
import requests
import threading
from email.utils import parsedate_to_datetime

from .exceptions import NetworkError
from web_app.utils.output import _log

logger = logging.getLogger("webrecon")

try:
    from colorama import Fore
except ImportError:
    class Fore:
        RED = GREEN = YELLOW = BLUE = CYAN = MAGENTA = WHITE = ""

# Longest we will ever sleep on a server-requested or computed backoff.
MAX_BACKOFF = 120


class RateLimitedSession(requests.Session):
    """HTTP session with adaptive rate limiting and backoff.

    Throttle state is class-level so every session in the scan shares it:
      - 429/503 backoff (Retry-After aware, exponential otherwise)
      - a minimum gap between requests (``--delay`` / stealth profile)
    """

    _lock = threading.Lock()
    _consecutive_429 = 0
    _backoff_until = 0.0
    _announced_backoff = False
    _min_interval = 0.0   # seconds between requests, scan-wide
    _next_slot = 0.0      # earliest time the next request may start

    @classmethod
    def set_delay(cls, seconds: float):
        """Set the scan-wide minimum gap between requests."""
        with cls._lock:
            cls._min_interval = max(0.0, float(seconds or 0.0))

    @classmethod
    def reset(cls):
        """Clear shared throttle state (between batch targets / tests)."""
        with cls._lock:
            cls._consecutive_429 = 0
            cls._backoff_until = 0.0
            cls._announced_backoff = False
            cls._min_interval = 0.0
            cls._next_slot = 0.0

    @classmethod
    def _wait_for_turn(cls):
        """Sleep for any active backoff window and inter-request delay."""
        with cls._lock:
            now = time.time()
            start = max(now, cls._backoff_until)
            if cls._min_interval > 0:
                # Reserve a slot so concurrent threads queue up instead of
                # all firing together once the delay has elapsed.
                start = max(start, cls._next_slot)
                cls._next_slot = start + cls._min_interval
            wait = start - now
        if wait > 0:
            time.sleep(min(wait, MAX_BACKOFF))

    def request(self, method, url, **kwargs):
        """Make HTTP request with rate-limit handling and backoff."""
        self._wait_for_turn()

        try:
            resp = super().request(method, url, **kwargs)
        except requests.exceptions.Timeout as e:
            logger.debug(f"Timeout on {method} {url}: {e}")
            raise NetworkError(f"Timeout: {url}") from None
        except requests.exceptions.ConnectionError as e:
            logger.debug(f"Connection error on {method} {url}: {e}")
            raise NetworkError(f"Connection error: {url}") from e
        except requests.exceptions.RequestException as e:
            logger.debug(f"Request exception on {method} {url}: {e}")
            raise NetworkError(f"Request failed: {url}") from e

        if resp.status_code in (429, 503):
            self._note_rate_limited(resp)
        elif resp.status_code < 400:
            with RateLimitedSession._lock:
                if RateLimitedSession._consecutive_429 > 0:
                    RateLimitedSession._consecutive_429 = 0
                    RateLimitedSession._announced_backoff = False

        return resp

    @staticmethod
    def _parse_retry_after(raw):
        """Return Retry-After in seconds, or None if absent/unparseable."""
        if not raw:
            return None
        raw = raw.strip()
        if raw.isdigit():
            return int(raw)
        try:
            return max(0, parsedate_to_datetime(raw).timestamp() - time.time())
        except Exception as e:
            logger.debug(f"Failed to parse Retry-After header: {e}")
            return None

    def _note_rate_limited(self, resp):
        retry_after = self._parse_retry_after(resp.headers.get("Retry-After"))

        with RateLimitedSession._lock:
            RateLimitedSession._consecutive_429 += 1
            expo = min(2 ** RateLimitedSession._consecutive_429, 60)
            # Cap a server-requested wait so a hostile/broken header can't
            # stall the whole scan indefinitely.
            backoff = min(retry_after, MAX_BACKOFF) if retry_after is not None else expo
            RateLimitedSession._backoff_until = time.time() + backoff

            if not RateLimitedSession._announced_backoff:
                src = "Retry-After" if retry_after is not None else "exponential"
                print(f"  {Fore.YELLOW}⏱ Rate limited (HTTP {resp.status_code}) "
                      f"— backing off {backoff:.0f}s ({src})")
                RateLimitedSession._announced_backoff = True
                logger.warning(f"Rate limited: {resp.status_code}, backing off {backoff:.0f}s")


def make_session(config) -> requests.Session:
    """Create HTTP session with auth, proxy, and rate limiting."""
    s = RateLimitedSession()
    s.headers["User-Agent"] = config.user_agent
    s.verify = False

    # Honour --delay / stealth profile for our own requests, not just ffuf.
    delay = getattr(config, "delay", 0.0)
    if isinstance(delay, (int, float)) and delay > 0:
        RateLimitedSession.set_delay(delay)

    if config.proxy:
        s.proxies = {"http": config.proxy, "https": config.proxy}

    # Authenticated session: cookies
    if config.cookie:
        for kv in config.cookie.split(";"):
            kv = kv.strip()
            if "=" in kv:
                k, v = kv.split("=", 1)
                s.cookies.set(k.strip(), v.strip())

    # Extra headers (Authorization: Bearer …, X-API-Key: …, etc.)
    if config.extra_headers:
        for h in config.extra_headers:
            if ":" in h:
                k, v = h.split(":", 1)
                s.headers[k.strip()] = v.strip()

    return s


def detect_scheme(target: str, config) -> str:
    """Detect if target responds to https or http. Defaults to http if both fail."""
    sess = make_session(config)
    for scheme in ("https", "http"):
        try:
            sess.get(f"{scheme}://{target}", timeout=config.timeout,
                     allow_redirects=False)
            print(f"{Fore.GREEN}  ✓ Scheme detected: {scheme}")
            logger.info(f"Detected scheme for {target}: {scheme}")
            return scheme
        except Exception as e:
            logger.debug(f"{scheme} failed for {target}: {e}")
            continue

    print(f"{Fore.YELLOW}  ⚠ No response on https or http — defaulting to http")
    logger.warning(f"Could not detect scheme for {target}, defaulting to http")
    return "http"


def revalidate_session(cfg, out: str) -> bool:
    """Verify session is still authenticated if auth-check-url/text configured."""
    if not cfg.auth_check_url or not cfg.auth_check_text:
        return True

    def _fail(msg: str, colour=Fore.YELLOW) -> bool:
        print(f"  {colour}⚠ {msg}")
        try:
            _log(out, f"> ⚠️ {msg}")
        except OSError as e:
            logger.debug(f"Could not write auth-check result to report: {e}")
        return False

    try:
        sess = make_session(cfg)
        r = sess.get(cfg.auth_check_url, timeout=cfg.timeout)
    except requests.exceptions.RequestException as e:
        logger.warning(f"Auth check network error: {e}")
        return _fail(f"Auth check network error: {e}")
    except Exception as e:
        logger.exception("Unexpected error in auth check")
        return _fail(f"Auth check error: {type(e).__name__}: {str(e)[:80]}")

    if cfg.auth_check_text in r.text:
        logger.info(f"Session authentication verified at {cfg.auth_check_url}")
        return True

    logger.warning(f"Auth check failed: expected text not found in {cfg.auth_check_url}")
    return _fail("Auth check failed — session may have expired!", Fore.RED)
