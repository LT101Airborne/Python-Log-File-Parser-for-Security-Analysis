# Security Log Parser

A Python-based security analysis tool that parses structured server and application logs using regular expressions, automatically identifies anomalous patterns, and flags potential security incidents with severity ratings.

Built as a portfolio project demonstrating Python, regex engineering, log analysis, and security automation skills.

---

## Features

| Capability | Details |
|---|---|
| **Multi-format parsing** | Apache access, Nginx error, auth/syslog, JSON |
| **Auto-detection** | Heuristic format detection from file content |
| **Threat detection** | SQL injection, XSS, path traversal, brute-force, scanner UA, privilege escalation |
| **Severity ratings** | INFO / LOW / MEDIUM / HIGH / CRITICAL |
| **Output formats** | Console (color), JSON, CSV |
| **Extensible** | Add new formats in `src/parser.py`; new rules in `src/detector.py` |
| **Zero dependencies** | Standard library only at runtime |

---

## Quick Start

```bash
# Clone and enter the project
git clone https://github.com/<your-username>/log-parser-security.git
cd log-parser-security

# (Optional) create a virtual environment
python -m venv .venv && source .venv/bin/activate

# No install step needed — zero runtime dependencies

# Run against the included sample logs
python main.py sample_logs/apache_access.log
python main.py sample_logs/auth.log
```

### Save reports to disk

```bash
python main.py sample_logs/apache_access.log \
    --output reports/ \
    --report-format json csv text
```

### Scan multiple files

```bash
python main.py sample_logs/*.log --output reports/
```

---

## CLI Reference

```
usage: main.py [-h] [--format FORMAT] [--output DIR]
               [--report-format {text,json,csv} ...]
               [--brute-threshold N] [--scan-threshold N]
               [--no-color] [--verbose]
               LOG_FILE [LOG_FILE ...]
```

| Flag | Default | Description |
|---|---|---|
| `--format` | `auto` | Log format: `apache_access`, `nginx_error`, `auth_log`, `syslog`, `json`, or `auto` |
| `--output` | stdout | Directory to write report files |
| `--report-format` | `text` | One or more of `text json csv` |
| `--brute-threshold` | `5` | Failed-login count before brute-force alert |
| `--scan-threshold` | `100` | Requests per IP before scan alert |
| `--no-color` | off | Disable ANSI colours |
| `--verbose` | off | Enable debug logging |

**Exit codes:** `0` = no findings; `1` = HIGH findings; `2` = CRITICAL findings  
(useful for CI/CD pipeline integration)

---

## Detection Rules

| Rule ID | Severity | Description |
|---|---|---|
| `AUTH_BRUTE_FORCE` | HIGH | ≥ N consecutive auth failures from one IP |
| `AUTH_BRUTE_FORCE_SUSTAINED` | CRITICAL | Ongoing brute-force past initial threshold |
| `PRIV_ESCALATION` | MEDIUM | `sudo`, `passwd`, `useradd`, `chmod` root patterns |
| `WEB_SQLI_ATTEMPT` | CRITICAL | `UNION SELECT`, `OR 1=1`, and other SQLi signatures |
| `WEB_XSS_ATTEMPT` | HIGH | `<script>`, `javascript:`, event-handler injection |
| `WEB_PATH_TRAVERSAL` | HIGH | `../`, `%2e%2e/`, and URL-encoded variants |
| `WEB_SENSITIVE_PATH` | HIGH | Requests to `/etc/passwd`, `.git/`, `wp-config.php`, etc. |
| `WEB_SCANNER_UA` | HIGH | Known scanner user-agents (Nikto, sqlmap, Nessus, …) |
| `WEB_HIGH_VOLUME` | MEDIUM | High request volume per IP (configurable threshold) |
| `WEB_4XX_PROBING` | MEDIUM | Excessive 4xx errors per IP suggesting fuzzing |
| `GENERIC_SQLI` | HIGH | SQLi in non-web log formats |

---

## Project Structure

```
log-parser-security/
├── main.py                    # CLI entry point
├── src/
│   ├── __init__.py
│   ├── parser.py              # Multi-format log parsing engine
│   ├── detector.py            # Threat detection rules & Finding dataclass
│   └── reporter.py            # Text / JSON / CSV report generation
├── tests/
│   ├── test_parser.py         # Parser unit tests
│   ├── test_detector.py       # Detector unit tests
│   └── test_reporter.py       # Reporter unit tests
├── sample_logs/
│   ├── apache_access.log      # Sample web access log with attack traffic
│   └── auth.log               # Sample SSH / sudo log with brute-force
├── requirements.txt
├── .gitignore
└── README.md
```

---

## Running Tests

```bash
pip install pytest pytest-cov
pytest tests/ -v
```

With coverage:

```bash
pytest tests/ --cov=src --cov-report=term-missing
```

---

## Adding a New Log Format

1. Add a compiled regex to `LOG_FORMATS` in `src/parser.py`.  
   Named groups become event fields automatically.

2. Optionally extend `_detect_format()` to auto-detect the new format.

3. Add detection rules in `src/detector.py` by checking `event["_format"]`  
   inside `ThreatDetector.ingest()`.

---

## Adding a New Detection Rule

```python
# src/detector.py — inside ThreatDetector._check_web_event()

_MY_PATTERN_RE = re.compile(r"my_attack_signature", re.IGNORECASE)

if _MY_PATTERN_RE.search(path):
    findings.append(Finding(
        rule_id="WEB_MY_RULE",
        severity="HIGH",
        description=f"My attack detected from {ip}",
        source_ip=ip,
        affected_resource=path,
        sample_raw=raw,
        timestamp=ts,
        tags=["my-tag"],
    ))
```

---

## Using as a Library

```python
from src.parser import LogParser
from src.detector import ThreatDetector
from src.reporter import Reporter

parser   = LogParser(log_format="auto")
detector = ThreatDetector(brute_threshold=3)

for event in parser.parse_file("/var/log/auth.log"):
    detector.ingest(event)

reporter = Reporter(
    findings=detector.findings,
    source_files=["/var/log/auth.log"],
)

print(reporter.to_text())
reporter.save("reports/", formats=["json", "csv"])
```

---

## Tech Stack

- **Python 3.11+**
- **`re`** — regular expression engine for all pattern matching
- **`dataclasses`** — typed `Finding` objects
- **`collections.Counter`** — IP-level event aggregation
- **`csv`, `json`** — report serialisation
- **`pathlib`** — cross-platform file handling
- **`pytest`** — unit test suite

---

## License

MIT
