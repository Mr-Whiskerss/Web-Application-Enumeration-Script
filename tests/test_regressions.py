"""
Regression tests for bugs fixed in the shared core and in web_app.py's
orchestration (resume, config precedence, phase isolation, throttling).

web_app.py is loaded by file path because the ``web_app`` package in the same
directory shadows it for a normal ``import web_app``.
"""

import importlib.util
import json
import os
import sys
import threading
import time
from pathlib import Path
from unittest.mock import Mock, patch

import pytest
import requests

from web_app.core import (
    Finding, NetworkError, RateLimitedSession, ScanState, ScopeChecker,
    Severity, ToolNotFound, clear_findings, get_findings, load_findings,
    restore_findings, save_findings,
)
from web_app.utils.helpers import validate

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _clean_shared_state():
    RateLimitedSession.reset()
    clear_findings()
    yield
    RateLimitedSession.reset()
    clear_findings()


@pytest.fixture(scope="module")
def wr():
    """The web_app.py script, imported as a module."""
    sys.path.insert(0, str(ROOT))
    spec = importlib.util.spec_from_file_location("webrecon_script", ROOT / "web_app.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ── Session ──────────────────────────────────────────────────────────────────

class TestSession:
    def test_network_error_is_a_requests_exception(self):
        """Handlers written as `except requests.RequestException` still work."""
        assert issubclass(NetworkError, requests.exceptions.RequestException)

    @patch("requests.Session.request", side_effect=requests.exceptions.ReadTimeout())
    def test_timeout_raises_network_error(self, _):
        with pytest.raises(NetworkError):
            RateLimitedSession().get("http://example.invalid")

    @patch("requests.Session.request", return_value=Mock(status_code=200, headers={}))
    def test_delay_spaces_out_requests(self, _):
        RateLimitedSession.set_delay(0.05)
        s = RateLimitedSession()
        start = time.time()
        for _i in range(4):
            s.get("http://example.invalid")
        # 4 requests → 3 gaps of 0.05s
        assert time.time() - start >= 0.14

    @patch("requests.Session.request", return_value=Mock(status_code=200, headers={}))
    def test_delay_applies_across_threads(self, _):
        RateLimitedSession.set_delay(0.05)
        start = time.time()
        threads = [threading.Thread(target=lambda: RateLimitedSession().get("http://x.invalid"))
                   for _i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert time.time() - start >= 0.14

    @patch("requests.Session.request", return_value=Mock(status_code=200, headers={}))
    def test_no_delay_by_default(self, _):
        s = RateLimitedSession()
        start = time.time()
        for _i in range(20):
            s.get("http://example.invalid")
        assert time.time() - start < 0.5


# ── Scan state ───────────────────────────────────────────────────────────────

class TestScanState:
    def test_resume_false_discards_previous_state(self, tmp_path):
        f = str(tmp_path / "s.json")
        ScanState(f, "example.com").mark("crawler")
        st = ScanState(f, "example.com", resume=False)
        assert not st.done("crawler")
        assert not os.path.exists(f)

    def test_resume_true_keeps_previous_state(self, tmp_path):
        f = str(tmp_path / "s.json")
        ScanState(f, "example.com").mark("crawler")
        assert ScanState(f, "example.com", resume=True).done("crawler")

    def test_concurrent_marks_are_all_recorded(self, tmp_path):
        f = str(tmp_path / "s.json")
        st = ScanState(f, "example.com")
        threads = [threading.Thread(target=st.mark, args=(f"phase{i}",)) for i in range(40)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        with open(f) as fh:
            assert sorted(json.load(fh)["done"]) == sorted(f"phase{i}" for i in range(40))


# ── Scope ────────────────────────────────────────────────────────────────────

class TestScope:
    @pytest.fixture
    def scope(self, tmp_path):
        p = tmp_path / "scope.txt"
        p.write_text("example.com\n*.wild.org\n10.0.0.0/24   # lab\n2001:db8::/32\n")
        return ScopeChecker(str(p))

    def test_missing_scope_file_is_an_error(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            ScopeChecker(str(tmp_path / "typo.txt"))

    def test_host_with_port(self, scope):
        assert scope.check("example.com:8443") is True
        assert scope.check("app.example.com:8443") is True
        assert scope.check("10.0.0.5:8080") is True
        assert scope.check("10.0.1.5:8080") is False
        assert scope.check("[2001:db8::1]:443") is True

    def test_wildcard_and_lookalikes(self, scope):
        assert scope.check("a.wild.org") is True
        assert scope.check("notexample.com") is False
        assert scope.check("example.com.evil.net") is False

    def test_all_resolved_addresses_must_be_in_scope(self, scope):
        inside = (2, 1, 6, "", ("10.0.0.9", 0))
        outside = (2, 1, 6, "", ("203.0.113.9", 0))
        with patch("socket.getaddrinfo", return_value=[inside]):
            assert scope.check("host.other.net") is True
        with patch("socket.getaddrinfo", return_value=[inside, outside]):
            assert scope.check("host.other.net") is False

    def test_unresolvable_host_is_out_of_scope(self, scope):
        with patch("socket.getaddrinfo", side_effect=OSError):
            assert scope.check("nx.other.net") is False


# ── Findings ─────────────────────────────────────────────────────────────────

class TestFindingsPersistence:
    def test_save_load_round_trip(self, tmp_path):
        p = str(tmp_path / "f.json")
        original = [Finding("A", Severity.HIGH, "d", evidence="e", phase="p"),
                    Finding("B", Severity.INFO, "d2")]
        save_findings(original, p)
        assert load_findings(p) == original

    def test_load_tolerates_missing_and_corrupt_files(self, tmp_path):
        assert load_findings(str(tmp_path / "none.json")) == []
        bad = tmp_path / "bad.json"
        bad.write_text("{not json")
        assert load_findings(str(bad)) == []
        mixed = tmp_path / "mixed.json"
        mixed.write_text(json.dumps([{"title": "ok", "severity": "LOW", "description": "d"},
                                     {"nonsense": 1}, "str"]))
        assert [f.title for f in load_findings(str(mixed))] == ["ok"]

    def test_restore_seeds_store_and_dedup(self):
        f = Finding("A", Severity.HIGH, "d", evidence="e")
        assert restore_findings([f, f]) == 1
        assert restore_findings([f]) == 0
        assert get_findings() == [f]


# ── Target validation ────────────────────────────────────────────────────────

@pytest.mark.parametrize("target,expected", [
    ("example.com", "domain"), ("example.com:8443", "domain"),
    ("10.0.0.1", "ip"), ("10.0.0.1:8080", "ip"),
    ("example.com:0", None), ("example.com:65536", None), ("example.com:", None),
    ("10.0.0.256", None), ("10.0.0.1:99999", None), ("example.com:80:80", None),
])
def test_validate_targets(target, expected):
    assert validate(target) == expected


# ── Config manager ───────────────────────────────────────────────────────────

class TestConfigManager:
    def test_set_does_not_leak_into_defaults(self):
        from config import ConfigManager, DEFAULT_CONFIG
        with patch("pathlib.Path.home", return_value=Path("/nonexistent")), \
             patch("pathlib.Path.cwd", return_value=Path("/nonexistent")):
            ConfigManager().set("scanning.threads", 999)
            assert DEFAULT_CONFIG["scanning"]["threads"] == 5
            assert ConfigManager().get("scanning.threads") == 5

    def test_missing_explicit_config_is_an_error(self, tmp_path):
        from config import ConfigManager
        with pytest.raises(FileNotFoundError):
            ConfigManager(explicit_config=str(tmp_path / "typo.yaml"))

    def test_numeric_setting_from_env_var(self, tmp_path, monkeypatch):
        from config import ConfigManager, validate_config
        monkeypatch.setenv("WR_THREADS", "8")
        cfg_file = tmp_path / "c.yaml"
        cfg_file.write_text("scanning:\n  threads: $WR_THREADS\n")
        cfg = ConfigManager(explicit_config=str(cfg_file))
        validate_config(cfg)
        assert cfg.get("scanning.threads") == 8


# ── web_app.py orchestration ─────────────────────────────────────────────────

class TestScriptOrchestration:
    def test_script_uses_the_shared_core(self, wr):
        """The script must run the same classes the test-suite exercises."""
        assert wr.RateLimitedSession is RateLimitedSession
        assert wr.ScanState is ScanState
        assert wr.ScopeChecker is ScopeChecker
        assert wr.Finding is Finding

    def test_failing_phase_does_not_stop_the_scan(self, wr, tmp_path):
        out = str(tmp_path / "r.md")
        wr._FAILED_PHASES.clear()

        def phase_boom(*_a):
            raise ToolNotFound("nslookup")

        assert wr._run_phase(out, phase_boom, "t") is None
        assert wr._run_phase(out, lambda *_a: {"tech": 1}, "t") == {"tech": 1}
        assert [n for n, _ in wr._FAILED_PHASES] == ["boom"]
        assert "boom" in Path(out).read_text()
        wr._FAILED_PHASES.clear()

    def test_keyboard_interrupt_is_not_swallowed(self, wr, tmp_path):
        def phase_stop(*_a):
            raise KeyboardInterrupt

        with pytest.raises(KeyboardInterrupt):
            wr._run_phase(str(tmp_path / "r.md"), phase_stop)

    def test_parallel_phases_are_isolated(self, wr, tmp_path):
        out = str(tmp_path / "r.md")
        wr._FAILED_PHASES.clear()
        ran = []

        def bad():
            raise RuntimeError("x")

        wr._run_parallel(2, out, {"good": (ran.append, 1), "bad": (bad,)})
        assert ran == [1]
        assert [n for n, _ in wr._FAILED_PHASES] == ["bad"]
        wr._FAILED_PHASES.clear()

    def test_discovered_state_round_trip(self, wr, tmp_path):
        p = str(tmp_path / "d.json")
        wr._reset_scan_state()
        wr.DISCOVERED.add_urls(["http://t/a?x=1"])
        wr._save_discovered(p)
        wr._reset_scan_state()
        assert wr._load_discovered(p) == 1
        assert "x" in wr.DISCOVERED.params
        wr._reset_scan_state()

    def _scan(self, wr, tmp_path, monkeypatch, *argv):
        """Run main() with every phase stubbed out; return the ScanConfig used."""
        seen = {}
        for name in dir(wr):
            if name.startswith("phase_"):
                monkeypatch.setattr(wr, name, lambda *a, **k: None)
        monkeypatch.setattr(wr, "detect_scheme", lambda *a, **k: "http")
        monkeypatch.setattr(wr, "detect_catchall", lambda *a, **k: None)
        real = wr._apply_profile

        def spy(args, cfg):
            seen["cfg"] = real(args, cfg)
            return seen["cfg"]

        monkeypatch.setattr(wr, "_apply_profile", spy)
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(Path, "home", lambda: tmp_path / "nohome")
        monkeypatch.setattr(sys, "argv", ["web_app.py", "-t", "example.com", "--auto", *argv])
        wr.main()
        return seen["cfg"]

    def test_cli_beats_config_file_even_at_default_value(self, wr, tmp_path, monkeypatch):
        (tmp_path / "c.yaml").write_text(
            "scanning:\n  timeout: 30\n  threads: 9\n  proxy: http://127.0.0.1:8080\n"
            "integrations:\n  webhook_threshold: LOW\n")
        # --timeout 10 equals the built-in default; it must still win over the file.
        cfg = self._scan(wr, tmp_path, monkeypatch, "-C", "c.yaml", "--timeout", "10",
                         "--profile", "recon")
        assert cfg.timeout == 10
        assert cfg.threads == 9                       # from file
        assert cfg.proxy == "http://127.0.0.1:8080"   # from file
        assert cfg.webhook_threshold == Severity.LOW  # from file

    def test_stealth_profile_throttles_own_requests(self, wr, tmp_path, monkeypatch):
        cfg = self._scan(wr, tmp_path, monkeypatch, "--profile", "recon", "--delay", "0.3")
        assert cfg.delay == 0.3
        assert RateLimitedSession._min_interval == 0.3

    def test_rerun_without_resume_starts_fresh(self, wr, tmp_path, monkeypatch):
        ScanState(str(tmp_path / "webrecon.state.json"), "example.com").mark("crawler")
        save_findings([Finding("old", Severity.HIGH, "d")],
                      str(tmp_path / "webrecon.findings.json"))
        self._scan(wr, tmp_path, monkeypatch, "--profile", "recon")
        assert not (tmp_path / "webrecon.state.json").exists()
        assert json.loads((tmp_path / "webrecon.findings.json").read_text()) == []

    def test_resume_keeps_earlier_findings(self, wr, tmp_path, monkeypatch):
        ScanState(str(tmp_path / "webrecon.state.json"), "example.com").mark("crawler")
        save_findings([Finding("old", Severity.HIGH, "d")],
                      str(tmp_path / "webrecon.findings.json"))
        self._scan(wr, tmp_path, monkeypatch, "--profile", "recon", "--resume")
        saved = json.loads((tmp_path / "webrecon.findings.json").read_text())
        assert [f["title"] for f in saved] == ["old"]
        assert "old" in (tmp_path / "webrecon.report.html").read_text()

    @pytest.mark.parametrize("argv", [
        ["-C", "missing.yaml"], ["--scope-file", "missing.txt"],
    ])
    def test_missing_input_files_abort(self, wr, tmp_path, monkeypatch, argv):
        with pytest.raises(SystemExit) as e:
            self._scan(wr, tmp_path, monkeypatch, *argv)
        assert e.value.code == 1

    @pytest.mark.parametrize("argv", [
        ["--timeout", "0"], ["--delay", "-1"], ["--resume", "--fresh"],
        ["--profile", "aggressive"],
    ])
    def test_bad_arguments_rejected(self, wr, tmp_path, monkeypatch, argv):
        with pytest.raises(SystemExit) as e:
            self._scan(wr, tmp_path, monkeypatch, *argv)
        assert e.value.code == 2
