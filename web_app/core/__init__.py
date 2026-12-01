"""
WebRecon Core Module

Core functionality for scanning:
- Session management (HTTP requests with rate limiting)
- Scan state (resumability, phase tracking)
- Finding management (collection, deduplication, reporting)
- Scope checking (CIDR/domain validation)
- Discovered state (shared state across phases)
- Scan configuration data structures and exception types
"""

from .exceptions import (
    WebReconException, ToolNotFound, NetworkError, ParseError, ConfigError,
)
from .session import RateLimitedSession, make_session, detect_scheme, revalidate_session
from .state import ScanState, ScopeChecker, DiscoveredState, split_host_port
from .discovery import DISCOVERED
from .findings import (
    Finding, Severity, add_finding, webhook_notify, pentestdb_push,
    save_findings, load_findings, restore_findings, get_findings, clear_findings,
)
from .config import ScanConfig, ScanProfile, TargetType, DEFAULT_UA, DEFAULT_TIMEOUT

__all__ = [
    "WebReconException", "ToolNotFound", "NetworkError", "ParseError", "ConfigError",
    "RateLimitedSession", "make_session", "detect_scheme", "revalidate_session",
    "ScanState", "ScopeChecker", "DiscoveredState", "split_host_port", "DISCOVERED",
    "Finding", "Severity", "add_finding", "webhook_notify", "pentestdb_push",
    "save_findings", "load_findings", "restore_findings", "get_findings", "clear_findings",
    "ScanConfig", "ScanProfile", "TargetType", "DEFAULT_UA", "DEFAULT_TIMEOUT",
]
