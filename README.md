# WebRecon

**Web application reconnaissance and enumeration for authorised penetration tests.**

WebRecon runs the tools you already use — `nmap`, `nuclei`, `katana`, `ffuf`, `arjun`, `wpscan`, `wafw00f`, `subfinder` and others — in a sensible order, adds its own checks for the gaps between them, and collects everything into one Markdown, HTML and JSON report per target.

> **Only scan systems you own or are authorised, in writing, to test.** See [Responsible use](#responsible-use).

---

## Contents

- [What it does](#what-it-does)
- [Install](#install)
- [Quick start](#quick-start)
- [Scan profiles](#scan-profiles)
- [Options](#options)
- [Config files](#config-files)
- [Scope enforcement](#scope-enforcement)
- [Authenticated scanning](#authenticated-scanning)
- [Output](#output)
- [Resume and diff](#resume-and-diff)
- [Integrations](#integrations)
- [Project layout](#project-layout)
- [Development](#development)
- [Responsible use](#responsible-use)
- [License](#license)

---

## What it does

A scan runs in up to six stages. How many of them run depends on the [profile](#scan-profiles).

| Stage | Covers |
|---|---|
| 1. Passive recon | DNS, WHOIS, certificate transparency, Wayback URLs and parameters, Google dorks, email harvesting, subdomain enumeration, favicon hash, DNS posture (SPF, DMARC, DNSSEC, CAA, zone transfer) |
| 2. Active recon | Port scan, WAF/CDN detection, virtual-host fuzzing |
| 3. Technology and content | Tech fingerprinting and CMS/framework playbooks, robots/sitemap, crawling, OpenAPI/Swagger/WSDL parsing, exposed source and config files, directory and hidden-parameter discovery |
| 4. HTTP analysis | Security headers and cookies, CORS, OAuth/OIDC endpoints, CSP, host header, CRLF, CSRF tokens, JWTs, HTTP methods, 401/403 handling |
| 5. Vulnerability checks | TLS, Nikto, nuclei, JavaScript secrets, GraphQL, path traversal, open redirect, reflected input, SQL injection, SSRF, SSTI, XXE, default credentials, request smuggling, WebSockets, prototype pollution |
| 6. Infrastructure | Cloud storage buckets, screenshots |

A few things worth knowing about how it behaves:

- **Discovery feeds the later stages.** URLs and parameters found by the crawler, Wayback and API schemas are what the stage 5 checks test, rather than a fixed wordlist.
- **Catch-all detection.** Sites that return `200` for every path are detected up front, so "this path exists" findings aren't false positives.
- **Missing tools don't stop a scan.** A phase whose tool isn't installed is skipped and listed at the end, so you can see what wasn't covered.
- **A failing phase doesn't stop a scan either.** The error is recorded, the scan moves on, and the report lists which phases failed.
- **Rate limiting is respected.** On `429`/`503` the whole scan backs off, honouring `Retry-After`.

## Install

Requires Python 3.8 or newer.

```bash
git clone https://github.com/Mr-Whiskerss/Web-Application-Enumeration-Script.git
cd Web-Application-Enumeration-Script
pip install -r requirements.txt
chmod +x web_app.py
```

Run `web_app.py` from the cloned folder: it loads the `web_app/` package that sits next to it.

Optional Python package:

```bash
pip install mmh3    # Shodan-compatible favicon hash (falls back to SHA-256 without it)
```

### External tools

None of these are required, but each one you install adds coverage. On Kali or Parrot most are already present.

| Tool | Used for | Install |
|---|---|---|
| `nmap` | Port scanning | `apt install nmap` |
| `dig`, `nslookup`, `whois` | DNS and WHOIS lookups | `apt install dnsutils whois` |
| `dnsrecon` | DNS enumeration | `apt install dnsrecon` |
| `theHarvester` | Email/OSINT | `apt install theharvester` |
| `subfinder` | Subdomain enumeration | `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| `subjack` | Subdomain takeover checks | `go install github.com/haccer/subjack@latest` |
| `wafw00f` | WAF detection | `pip install wafw00f` |
| `whatweb` | Tech fingerprinting | `apt install whatweb` |
| `webanalyze` | Tech fingerprinting | `go install github.com/rverton/webanalyze/cmd/webanalyze@latest` |
| `katana` | Crawling | `go install github.com/projectdiscovery/katana/cmd/katana@latest` |
| `ffuf` | Content and vhost discovery | `apt install ffuf` |
| `arjun` | Hidden parameters | `pip install arjun` |
| `nuclei` | Templated scanning | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` |
| `nikto` | Web server scanning | `apt install nikto` |
| `testssl` | TLS analysis | `apt install testssl.sh` |
| `wpscan` | WordPress | `gem install wpscan` |
| `droopescan` | Drupal | `pip install droopescan` |
| `joomscan` | Joomla | [OWASP/joomscan](https://github.com/OWASP/joomscan) |
| `gowitness` | Screenshots | `go install github.com/sensepost/gowitness@latest` |

## Quick start

```bash
# Full scan of one target
./web_app.py -t example.com --auto

# Passive recon only — nothing is sent to the target's web server
./web_app.py -t example.com --auto --profile recon

# Slow and quiet, with intrusive checks left out
./web_app.py -t example.com --auto --profile stealth

# Through Burp, with an out-of-band callback host for SSRF/XXE checks
./web_app.py -t example.com --auto \
    --proxy http://127.0.0.1:8080 \
    --oob-url xxxxxx.oast.live

# A list of targets, kept inside an agreed scope
./web_app.py -iL targets.txt --scope-file scope.txt --auto
```

Targets can be a domain, an IPv4 address, either with a port (`example.com:8443`), or a full URL.

## Scan profiles

| Profile | Stages | Notes |
|---|---|---|
| `recon` | 1 | Passive only |
| `active` | 1–4 | No vulnerability checks |
| `full` | 1–6 | **Default.** Includes intrusive checks |
| `stealth` | 1–6 | At least 0.5s between requests, reduced threads and rate, intrusive checks off |

**The default `full` profile is intrusive.** It includes time-based SQL injection checks, request-smuggling probes, default-credential login attempts, Nikto and nuclei's intrusive templates. Add `--no-intrusive` to any profile to leave those out.

## Options

Run `./web_app.py --help` for the authoritative list.

**Target and run**

| Flag | Description |
|---|---|
| `-t, --target` | Target domain or IP (`host:port` accepted) |
| `-iL, --target-list` | File of targets, one per line; `#` comments and blank lines ignored |
| `-o, --output` | Output file prefix (default `webrecon`) |
| `--auto` | Run without interactive prompts |
| `--profile` | `recon`, `active`, `full` or `stealth` (default `full`) |
| `--no-intrusive` | Leave out intrusive checks |
| `-v, --verbose` | Debug logging and external tool stderr |

**Network and pacing**

| Flag | Description |
|---|---|
| `--proxy` | Proxy URL, e.g. `http://127.0.0.1:8080` |
| `--user-agent` | Custom User-Agent |
| `--timeout` | HTTP timeout in seconds (default 10) |
| `--delay` | Minimum gap between requests in seconds; applies to WebRecon's own requests and to ffuf (default 0) |
| `--rate` | Rate limit passed to external tools (default 50) |
| `--threads` | Thread count passed to external tools (default 5) |
| `--full-ports` | Scan all ports (`-p-`) |

**Checks**

| Flag | Description |
|---|---|
| `--oob-url` | Out-of-band callback host for SSRF/XXE checks |
| `--nuclei-severity` | Nuclei severity filter (default `medium,high,critical`) |
| `--whatweb-timeout` | WhatWeb timeout in seconds (default 120) |
| `--arjun-timeout` | Arjun timeout in seconds (default 1200) |
| `--google-api-key`, `--google-cx` | Google Custom Search credentials for dorking |
| `--google-dork-count` | Number of dorks to run (default 5) |

**Authentication** — see [Authenticated scanning](#authenticated-scanning)

| Flag | Description |
|---|---|
| `--cookie` | Session cookies: `name=val; name2=val2` |
| `--header` | Extra header, repeatable: `Authorization: Bearer xyz` |
| `--auth-check-url` | URL used to check the session is still logged in |
| `--auth-check-text` | Text expected in that page when logged in |

**Scope, state and config**

| Flag | Description |
|---|---|
| `--scope-file` | File of in-scope domains and CIDRs |
| `--resume` | Continue an interrupted scan |
| `--fresh` | Start from scratch (already the default without `--resume`) |
| `--diff` | Previous findings JSON to compare against |
| `-C, --config` | YAML config file |
| `--show-config` | Print the effective configuration and exit |

**Reporting and integrations**

| Flag | Description |
|---|---|
| `--no-html` | Skip the HTML report |
| `--webhook-url` | Discord or Slack webhook for findings |
| `--webhook-threshold` | Minimum severity to send (default `HIGH`) |
| `--pentestdb-url`, `--pentestdb-token` | POST findings to a self-hosted findings database |

## Config files

Settings you use every time can live in a YAML file instead of on the command line. Config files need PyYAML, which is in `requirements.txt`.

WebRecon merges these in order, each overriding the one before:

1. Built-in defaults
2. `~/.webrecon-config.yaml`
3. `./webrecon-config.yaml`
4. The file given with `-C`
5. Command-line flags

```yaml
scanning:
  timeout: 15
  threads: 5
  rate: 50
  delay: 0.2
  full_ports: false
  proxy: http://127.0.0.1:8080
  user_agent: "Mozilla/5.0 (pentest; contact security@example.com)"

tools:
  whatweb_timeout: 120
  arjun_timeout: 1200

integrations:
  webhook_url: https://hooks.slack.com/services/...
  webhook_threshold: HIGH
  pentestdb_url: http://127.0.0.1:5000
  pentestdb_token: ${PENTESTDB_TOKEN}
```

Environment variables are expanded, so `threads: $WEBRECON_THREADS` works. A `-C` path that doesn't exist is an error rather than being ignored.

`configs/` has ready-made examples: `config.example.yaml` (every option, commented), `config.minimal.yaml`, `config.stealth.yaml` and `config.aggressive.yaml`. Only the keys shown above are read by `web_app.py` today; the other sections in the example file are not wired in yet. See [CONFIG_SYSTEM.md](CONFIG_SYSTEM.md) for more.

## Scope enforcement

Give WebRecon a scope file and it refuses to scan anything outside it.

```
# scope.txt
example.com          # also covers every subdomain
*.example.org
203.0.113.0/24
2001:db8::/32
```

```bash
./web_app.py -iL targets.txt --scope-file scope.txt --auto
```

- A target is in scope if it matches a listed domain (or is a subdomain of one), or is an IP inside a listed range.
- A hostname that isn't listed is in scope only if **every** address it resolves to, IPv4 and IPv6, is inside a listed range.
- Anything that can't be shown to be in scope is skipped. In a target list, skipped entries don't stop the rest.
- A scope file that is missing or empty stops the run.

## Authenticated scanning

Pass a session so the scan sees what a logged-in user sees. Add a check URL and WebRecon re-tests the session before stages 3, 4 and 5, and warns if it has expired.

```bash
./web_app.py -t app.example.com --auto \
    --cookie "session=eyJhbGciOi...; csrftoken=abc123" \
    --header "Authorization: Bearer <token>" \
    --auth-check-url https://app.example.com/profile \
    --auth-check-text "Logout"
```

Cookies are also passed to katana, ffuf, arjun and nuclei.

## Output

Each target produces these files, named after the `-o` prefix (default `webrecon`). With `-iL`, the target is added to the prefix so each one gets its own set.

| File | Contents |
|---|---|
| `<prefix>.md` | Full report, including the output of every tool that ran |
| `<prefix>.report.html` | Self-contained HTML report with search and severity filters |
| `<prefix>.findings.json` | Findings as structured data |
| `<prefix>.state.json` | Completed phases, used by `--resume` |
| `<prefix>.discovered.json` | Crawled URLs, parameters and endpoints, used by `--resume` |

Each finding has a title, a severity (`INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), a description, evidence, a recommendation and the phase that produced it. Duplicates are removed.

The run ends with a severity count, a list of any phases that failed, and a list of tools that weren't installed.

## Resume and diff

```bash
# Continue an interrupted scan
./web_app.py -t example.com --auto --resume

# Compare this scan with an earlier one
./web_app.py -t example.com --auto --diff previous.findings.json
```

`--resume` skips the phases that already finished and keeps the findings and crawl data collected so far. Without it, a re-run starts from scratch and overwrites the previous output for that prefix.

`--diff` adds a section to the report listing findings that are new, resolved or unchanged since the earlier file.

## Integrations

**Webhooks.** Findings at or above the threshold are posted as they're found. Discord and Slack are both supported; the format is chosen from the URL.

```bash
./web_app.py -t example.com --auto \
    --webhook-url https://discord.com/api/webhooks/... \
    --webhook-threshold HIGH
```

**Findings database.** Every finding is sent as JSON to `<url>/api/findings`, with the token as a bearer header.

```bash
./web_app.py -t example.com --auto \
    --pentestdb-url http://127.0.0.1:5000 \
    --pentestdb-token <token>
```

## Project layout

```
web_app.py              The script you run: CLI, phase functions, orchestration
config.py               Config-file loading, merging and validation
configs/                Example YAML configs

web_app/
├── core/               Shared by web_app.py and covered by the tests
│   ├── session.py      Rate-limited HTTP session, scheme detection, auth check
│   ├── state.py        Scan state, scope checker, discovered URLs/params
│   ├── findings.py     Finding store, dedup, save/load, webhook and DB push
│   ├── config.py       ScanConfig, ScanProfile, TargetType
│   └── exceptions.py   Error types
├── utils/              Report logging, command runner, input validation, tool checks
├── reporting/          HTML, Markdown and JSON output
├── integrations/       Webhook and findings-DB clients
├── phases/             Unfinished port of the phase functions — not used at runtime
└── main.py             Unfinished modular entry point — not used at runtime

tests/                  Unit and regression tests
Old_Bash_Version/       The original Bash scripts, kept for reference
```

The phase functions still live in `web_app.py`. The copies in `web_app/phases/` and `web_app/main.py` are a partial port that doesn't import cleanly yet, so change phases in `web_app.py`.

## Development

```bash
pip install -r requirements-dev.txt
pytest                                   # whole suite, a few seconds, no network
pytest tests/test_regressions.py -v      # one file
pytest --cov=web_app --cov-report=html   # with coverage
```

The tests mock all network and tool calls. `tests/test_phases_sample.py` is skipped until the `web_app/phases/` port is finished.

To add a check:

1. Write a `phase_<name>(target, cfg, out, state)` function in `web_app.py`. Return early if `state.done("<name>")`, report with `add_finding(...)`, and call `state.mark("<name>")` at the end.
2. Call it from `run_single_target` with `run(phase_<name>, target, cfg, out, state)` in the stage it belongs to.
3. If it sends aggressive traffic, skip it when `cfg.no_intrusive` is set.
4. Add a test and run `pytest`.

See [TESTING.md](TESTING.md) for more on the test suite.

## Responsible use

WebRecon sends live traffic to its targets, and in the default profile some of that traffic is aggressive: it can trigger alerts, lock accounts or disturb fragile services.

- Only run it against systems you own or have **explicit written permission** to test. Scanning without permission may be illegal where you are.
- Use `--scope-file` to keep a scan inside the agreed boundaries.
- Start with `--profile recon` or `--no-intrusive` when you're confirming scope or the target is sensitive.
- Follow the rules of engagement for your assessment. You are responsible for how you use this tool.

## License

Released under the [GPL-3.0](LICENSE) license.
