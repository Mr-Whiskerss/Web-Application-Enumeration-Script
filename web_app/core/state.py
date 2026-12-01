"""
Scan State Management

Handles:
- Scan state tracking (resumability, phase completion)
- Discovered state (URLs, parameters, endpoints)
- Scope checking (CIDR/domain validation)
"""

import os
import json
import socket
import logging
import ipaddress
import threading
from datetime import datetime
from typing import List, Set, Optional
from urllib.parse import urlparse, parse_qs

logger = logging.getLogger("webrecon")


class DiscoveredState:
    """Shared state for discovered URLs, parameters, and endpoints."""

    def __init__(self):
        self._lock = threading.Lock()
        self.urls: Set[str] = set()
        self.params: Set[str] = set()
        self.endpoints: Set[str] = set()  # path-only, no query

    def add_urls(self, urls):
        """Add URLs and extract endpoints/parameters."""
        with self._lock:
            for u in urls:
                if not u:
                    continue
                self.urls.add(u)
                try:
                    parsed = urlparse(u)
                    if parsed.path:
                        self.endpoints.add(parsed.path)
                    if parsed.query:
                        for k in parse_qs(parsed.query).keys():
                            self.params.add(k)
                except Exception:
                    pass

    def add_params(self, params):
        """Add parameters."""
        with self._lock:
            self.params.update(p for p in params if p)

    def get_urls_with_params(self, limit: int = 50) -> List[str]:
        """Get URLs that have query parameters."""
        with self._lock:
            return [u for u in self.urls if "?" in u and "=" in u][:limit]


class ScanState:
    """Track scan progress for resumability."""

    def __init__(self, state_file: str, target: str, resume: bool = True):
        """
        Args:
            state_file: Path of the JSON state file.
            target: Target this state belongs to.
            resume: If False, any existing state is discarded so every phase
                runs again. If True, previously completed phases are skipped.
        """
        self._file = state_file
        self._target = target
        self._done: List[str] = []
        self._start = datetime.now().isoformat()
        self._lock = threading.Lock()   # phases mark() from worker threads

        if not resume:
            self._remove_file()
            return

        if os.path.exists(state_file):
            try:
                with open(state_file, "r") as fh:
                    d = json.load(fh)
                    saved_target = d.get("target")

                    if saved_target and saved_target != target:
                        print(
                            f"  \033[93m[STATE] Previous state was for '{saved_target}' — "
                            f"clearing (current target: '{target}')\033[0m"
                        )
                        try:
                            os.remove(state_file)
                        except OSError as e:
                            if logger:
                                logger.warning(f"Failed to remove old state file: {e}")
                        return

                    self._done = d.get("done", [])
                    self._start = d.get("start", self._start)

                    if self._done:
                        print(f"  \033[93m[RESUME] Completed phases: {', '.join(self._done)}\033[0m")
                        if logger:
                            logger.info(f"Resuming scan with completed phases: {self._done}")

            except json.JSONDecodeError as e:
                if logger:
                    logger.warning(f"Corrupted state file (invalid JSON): {e}. Starting fresh.")
                print(f"  \033[93m[STATE] State file corrupted, starting fresh.\033[0m")
            except IOError as e:
                if logger:
                    logger.warning(f"Failed to read state file: {e}")
                print(f"  \033[93m[STATE] Could not read state file, starting fresh.\033[0m")
            except Exception as e:
                if logger:
                    logger.error(f"Unexpected error loading state: {e}")
                print(f"  \033[93m[STATE] Unexpected error loading state, starting fresh.\033[0m")

    @property
    def completed(self) -> List[str]:
        """Phases completed so far (copy)."""
        with self._lock:
            return list(self._done)

    def done(self, phase: str) -> bool:
        """Check if phase is marked complete."""
        with self._lock:
            return phase in self._done

    def mark(self, phase: str):
        """Mark a phase as complete. Uses atomic write to prevent corruption."""
        with self._lock:
            if phase in self._done:
                return
            self._done.append(phase)

            try:
                # Write to a temp file then replace: atomic on POSIX and Windows.
                temp_file = self._file + ".tmp"
                with open(temp_file, "w") as fh:
                    json.dump(
                        {
                            "target": self._target,
                            "done": self._done,
                            "start": self._start,
                            "updated": datetime.now().isoformat(),
                        },
                        fh,
                        indent=2,
                    )
                os.replace(temp_file, self._file)
                logger.debug(f"Marked phase as complete: {phase}")

            except OSError as e:
                logger.error(f"Failed to write state file: {e}")
            except Exception as e:
                logger.error(f"Unexpected error marking phase: {e}")

    def _remove_file(self):
        try:
            os.remove(self._file)
        except FileNotFoundError:
            pass
        except OSError as e:
            logger.warning(f"Failed to remove state file: {e}")

    def clear(self):
        """Forget completed phases and delete the state file."""
        with self._lock:
            self._done = []
            self._remove_file()


def split_host_port(target: str) -> str:
    """Return just the host from 'host', 'host:port', '[v6]' or '[v6]:port'."""
    t = target.strip()
    if t.startswith("["):                       # [2001:db8::1]:8443
        return t[1:].split("]", 1)[0]
    if t.count(":") == 1:                       # host:port / 1.2.3.4:port
        host, port = t.split(":")
        if port.isdigit():
            return host
    return t                                    # bare host or bare IPv6


class ScopeChecker:
    """Validate targets against scope (IPv4/IPv6 CIDRs and domains).

    Fails closed: when a scope file is given, anything that cannot be shown
    to be in scope is treated as out of scope.
    """

    def __init__(self, scope_file: Optional[str] = None):
        self.domains: List[str] = []
        self.cidrs: List = []  # IPv4Network | IPv6Network
        self.enabled = scope_file is not None

        if scope_file is None:
            return
        if not os.path.isfile(scope_file):
            # Previously a typo'd path silently produced an empty scope.
            raise FileNotFoundError(f"Scope file not found: {scope_file}")

        with open(scope_file) as fh:
            for line in fh:
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                try:
                    self.cidrs.append(ipaddress.ip_network(line, strict=False))
                    continue
                except ValueError:
                    pass
                domain = line.lower()
                if domain.startswith("*."):
                    domain = domain[2:]
                self.domains.append(domain.strip("."))

    def _ip_in_scope(self, addr) -> bool:
        # `addr in net` is simply False across mismatched IP versions.
        return any(addr in net for net in self.cidrs)

    def check(self, target: str) -> bool:
        """Check if target (host, host:port, IP or IP:port) is in scope."""
        if not self.enabled:
            return True

        host = split_host_port(target)

        # IP literal check
        try:
            return self._ip_in_scope(ipaddress.ip_address(host))
        except ValueError:
            pass

        # Domain match
        t = host.lower().rstrip(".")
        if any(t == d or t.endswith("." + d) for d in self.domains):
            return True

        # Resolve domain → every address it resolves to (v4 and v6) must be
        # inside a scoped CIDR, otherwise traffic could land out of scope.
        if self.cidrs:
            try:
                infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
                addrs = {ipaddress.ip_address(i[4][0].split("%", 1)[0]) for i in infos}
            except (OSError, ValueError):
                return False
            return bool(addrs) and all(self._ip_in_scope(a) for a in addrs)

        return False
