"""
Scan configuration data structures.

ScanConfig is the per-target runtime configuration handed to every phase.
(Loading YAML config files lives in the top-level ``config.py``.)
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional

from .findings import Finding, Severity
from .state import ScanState, ScopeChecker

DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
              "AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/120.0.0.0 Safari/537.36")
DEFAULT_TIMEOUT = 10


class TargetType(Enum):
    IP = "ip"
    DOMAIN = "domain"


class ScanProfile(str, Enum):
    RECON = "recon"      # Passive only — no active probes
    ACTIVE = "active"    # Passive + active recon + tech (no vuln scan)
    FULL = "full"        # Everything
    STEALTH = "stealth"  # Full but throttled, no intrusive tools


@dataclass
class ScanConfig:
    target:          str
    target_type:     TargetType
    base_url:        str
    output_prefix:   str
    proxy:           Optional[str]  = None
    user_agent:      str            = DEFAULT_UA
    timeout:         int            = DEFAULT_TIMEOUT
    oob_url:         Optional[str]  = None
    scope_file:      Optional[str]  = None
    auto:            bool           = False
    rate:            int            = 50
    delay:           float          = 0.0
    full_ports:      bool           = False
    google_api_key:  Optional[str]  = None
    google_cx:       Optional[str]  = None
    google_dork_count: int          = 5
    diff_file:       Optional[str]  = None
    threads:         int            = 5
    verbose:         bool           = False
    # Auth
    cookie:          Optional[str]  = None
    extra_headers:   List[str]      = field(default_factory=list)
    auth_check_url:  Optional[str]  = None
    auth_check_text: Optional[str]  = None
    # Integrations
    webhook_url:     Optional[str]  = None
    webhook_threshold: Severity     = Severity.HIGH
    pentestdb_url:   Optional[str]  = None
    pentestdb_token: Optional[str]  = None
    # Scan control
    profile:         ScanProfile    = ScanProfile.FULL
    no_intrusive:    bool           = False
    nuclei_severity: str            = "medium,high,critical"
    html_report:     bool           = True
    # Tool timeouts
    whatweb_timeout: int            = 120
    arjun_timeout:   int            = 1200
    # Catch-all baseline (filled in at scan start)
    catchall_active: bool           = False
    catchall_size:   int            = 0
    catchall_body:   str            = ""


__all__ = [
    "DEFAULT_UA", "DEFAULT_TIMEOUT", "TargetType", "ScanProfile", "ScanConfig",
    # Re-exported for callers that import everything from here
    "Finding", "Severity", "ScanState", "ScopeChecker",
]
