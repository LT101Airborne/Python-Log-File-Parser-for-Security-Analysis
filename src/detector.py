"""
detector.py - Anomaly and threat-pattern detection engine.

Applies rule-based and statistical checks to parsed log events,
returning structured findings with severity ratings.
"""

import re
import logging
from collections import defaultdict, Counter
from dataclasses import dataclass, field
from typing import Sequence

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

SEVERITY_LEVELS = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")


@dataclass
class Finding:
    """A single security finding produced by the detector."""

    rule_id: str
    severity: str          # one of SEVERITY_LEVELS
    description: str
    source_ip: str = ""
    affected_resource: str = ""
    event_count: int = 1
    sample_raw: str = ""
    timestamp: str = ""
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "description": self.description,
            "source_ip": self.source_ip,
            "affected_resource": self.affected_resource,
            "event_count": self.event_count,
            "sample_raw": self.sample_raw,
            "timestamp": self.timestamp,
            "tags": self.tags,
        }


# ---------------------------------------------------------------------------
# Detection rules (regex-based)
# ---------------------------------------------------------------------------

# Patterns that indicate brute-force / credential stuffing in auth messages
_AUTH_FAILURE_RE = re.compile(
    r"(?:Failed password|authentication failure|Invalid user|"
    r"FAILED LOGIN|Bad password|pam_unix.*failure)",
    re.IGNORECASE,
)

# Privilege escalation indicators
_PRIV_ESC_RE = re.compile(
    r"(?:sudo:.*COMMAND|su\[.*\]|useradd|usermod|passwd|"
    r"chown\s+root|chmod\s+[0-9]*[67][0-9]*|visudo)",
    re.IGNORECASE,
)

# Web application attack signatures
_SQLI_RE = re.compile(
    r"(?:(?:union[\s+%20]+select|select[\s+%20]+.*[\s+%20]+from|"
    r"insert[\s+%20]+into|drop[\s+%20]+table|or[\s+%20]*1[\s+%20]*=[\s+%20]*1|"
    r"(?:--|;)[\s+%20]*(?:select|insert|update|delete)))",
    re.IGNORECASE,
)

_XSS_RE = re.compile(
    r"(?:<script|javascript:|on(?:load|error|click|mouseover)\s*=|"
    r"(?:%3c|&#x3c;)script)",
    re.IGNORECASE,
)

_PATH_TRAVERSAL_RE = re.compile(
    r"(?:\.\./|\.\.\\|%2e%2e(?:%2f|%5c)|\.\.%2f|%2e%2e/)",
    re.IGNORECASE,
)

_SCANNER_UA_RE = re.compile(
    r"(?:nikto|nmap|sqlmap|nessus|burpsuite|dirbuster|gobuster|"
    r"masscan|zgrab|nuclei|wfuzz|ffuf|hydra|medusa)",
    re.IGNORECASE,
)

# Sensitive paths targeted in web attacks
_SENSITIVE_PATH_RE = re.compile(
    r"(?:/etc/(?:passwd|shadow|hosts)|/proc/self|"
    r"/\.(?:git|env|aws|ssh)/|wp-config\.php|"
    r"\.(?:bak|old|orig|swp)|/admin(?:inator)?/|/phpmyadmin)",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Thresholds
# ---------------------------------------------------------------------------

BRUTE_FORCE_THRESHOLD = 5       # failed logins per IP before alert
SCAN_REQUEST_THRESHOLD = 100    # requests/IP that look like scanning
STATUS_4XX_THRESHOLD = 50       # 4xx errors per IP indicating probing


class ThreatDetector:
    """
    Stateful detector that accumulates events and emits Findings.

    Usage::

        detector = ThreatDetector()
        for event in parser.parse_file("auth.log"):
            detector.ingest(event)
        findings = detector.findings
    """

    def __init__(
        self,
        brute_threshold: int = BRUTE_FORCE_THRESHOLD,
        scan_threshold: int = SCAN_REQUEST_THRESHOLD,
    ):
        self.brute_threshold = brute_threshold
        self.scan_threshold = scan_threshold

        self._findings: list[Finding] = []

        # Counters keyed by IP
        self._auth_failures: Counter = Counter()
        self._requests_per_ip: Counter = Counter()
        self._4xx_per_ip: Counter = Counter()
        self._alerted_ips: set = set()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def ingest(self, event: dict) -> list[Finding]:
        """
        Process a single parsed log event and return any new findings.
        Findings are also accumulated in ``self.findings``.
        """
        new_findings: list[Finding] = []
        fmt = event.get("_format", "")

        if fmt in ("auth_log", "syslog"):
            new_findings += self._check_auth_event(event)
        elif fmt in ("apache_access", "nginx_error"):
            new_findings += self._check_web_event(event)
        else:
            # Generic message scan
            new_findings += self._check_generic(event)

        self._findings += new_findings
        return new_findings

    def ingest_all(self, events: Sequence[dict]) -> list[Finding]:
        """Ingest a sequence of events and return all findings."""
        all_new: list[Finding] = []
        for ev in events:
            all_new += self.ingest(ev)
        return all_new

    @property
    def findings(self) -> list[Finding]:
        return list(self._findings)

    def summary(self) -> dict:
        counts = Counter(f.severity for f in self._findings)
        return {
            "total_findings": len(self._findings),
            "by_severity": {s: counts.get(s, 0) for s in SEVERITY_LEVELS},
        }

    # ------------------------------------------------------------------
    # Rule implementations
    # ------------------------------------------------------------------

    def _check_auth_event(self, event: dict) -> list[Finding]:
        findings = []
        msg = event.get("message", "")
        ip = self._extract_ip(msg) or event.get("ip", "")
        ts = event.get("timestamp", "")

        # Brute-force detection
        if _AUTH_FAILURE_RE.search(msg):
            if ip:
                self._auth_failures[ip] += 1
                count = self._auth_failures[ip]
                if count == self.brute_threshold:
                    findings.append(Finding(
                        rule_id="AUTH_BRUTE_FORCE",
                        severity="HIGH",
                        description=(
                            f"Possible brute-force: {count} consecutive authentication "
                            f"failures from {ip}"
                        ),
                        source_ip=ip,
                        event_count=count,
                        sample_raw=event.get("_raw", ""),
                        timestamp=ts,
                        tags=["brute-force", "authentication"],
                    ))
                elif count > self.brute_threshold and count % 20 == 0:
                    # Escalate on continued failures
                    findings.append(Finding(
                        rule_id="AUTH_BRUTE_FORCE_SUSTAINED",
                        severity="CRITICAL",
                        description=(
                            f"Sustained brute-force: {count} failures from {ip}"
                        ),
                        source_ip=ip,
                        event_count=count,
                        sample_raw=event.get("_raw", ""),
                        timestamp=ts,
                        tags=["brute-force", "authentication", "sustained"],
                    ))

        # Privilege escalation
        if _PRIV_ESC_RE.search(msg):
            findings.append(Finding(
                rule_id="PRIV_ESCALATION",
                severity="MEDIUM",
                description=f"Privilege escalation activity detected: {msg[:120]}",
                source_ip=ip,
                sample_raw=event.get("_raw", ""),
                timestamp=ts,
                tags=["privilege-escalation"],
            ))

        return findings

    def _check_web_event(self, event: dict) -> list[Finding]:
        findings = []
        ip = event.get("ip", event.get("client", ""))
        path = event.get("path", event.get("request", ""))
        agent = event.get("agent", "")
        status = event.get("status", "")
        ts = event.get("timestamp", "")
        raw = event.get("_raw", "")

        # Request volume tracking
        if ip:
            self._requests_per_ip[ip] += 1
            total = self._requests_per_ip[ip]
            if total == self.scan_threshold and ip not in self._alerted_ips:
                self._alerted_ips.add(ip)
                findings.append(Finding(
                    rule_id="WEB_HIGH_VOLUME",
                    severity="MEDIUM",
                    description=f"High request volume from {ip}: {total} requests",
                    source_ip=ip,
                    event_count=total,
                    sample_raw=raw,
                    timestamp=ts,
                    tags=["scanning", "enumeration"],
                ))

        # 4xx error accumulation (probing)
        if status and status.startswith("4"):
            if ip:
                self._4xx_per_ip[ip] += 1
                if self._4xx_per_ip[ip] == STATUS_4XX_THRESHOLD:
                    findings.append(Finding(
                        rule_id="WEB_4XX_PROBING",
                        severity="MEDIUM",
                        description=(
                            f"Excessive 4xx errors from {ip}: likely probing/fuzzing"
                        ),
                        source_ip=ip,
                        event_count=self._4xx_per_ip[ip],
                        sample_raw=raw,
                        timestamp=ts,
                        tags=["probing", "fuzzing"],
                    ))

        # Scanner user-agent
        if agent and _SCANNER_UA_RE.search(agent):
            findings.append(Finding(
                rule_id="WEB_SCANNER_UA",
                severity="HIGH",
                description=f"Known security scanner user-agent detected: {agent[:80]}",
                source_ip=ip,
                sample_raw=raw,
                timestamp=ts,
                tags=["scanner", "reconnaissance"],
            ))

        combined = f"{path} {agent}"

        # Injection attacks
        if _SQLI_RE.search(path):
            findings.append(Finding(
                rule_id="WEB_SQLI_ATTEMPT",
                severity="CRITICAL",
                description=f"SQL injection pattern in request path from {ip}: {path[:120]}",
                source_ip=ip,
                affected_resource=path,
                sample_raw=raw,
                timestamp=ts,
                tags=["sqli", "injection", "owasp-a03"],
            ))

        if _XSS_RE.search(combined):
            findings.append(Finding(
                rule_id="WEB_XSS_ATTEMPT",
                severity="HIGH",
                description=f"XSS pattern detected from {ip}: {path[:120]}",
                source_ip=ip,
                affected_resource=path,
                sample_raw=raw,
                timestamp=ts,
                tags=["xss", "injection", "owasp-a03"],
            ))

        if _PATH_TRAVERSAL_RE.search(path):
            findings.append(Finding(
                rule_id="WEB_PATH_TRAVERSAL",
                severity="HIGH",
                description=f"Path traversal attempt from {ip}: {path[:120]}",
                source_ip=ip,
                affected_resource=path,
                sample_raw=raw,
                timestamp=ts,
                tags=["path-traversal", "lfi"],
            ))

        if _SENSITIVE_PATH_RE.search(path):
            findings.append(Finding(
                rule_id="WEB_SENSITIVE_PATH",
                severity="HIGH",
                description=f"Access to sensitive path from {ip}: {path[:120]}",
                source_ip=ip,
                affected_resource=path,
                sample_raw=raw,
                timestamp=ts,
                tags=["sensitive-path", "recon"],
            ))

        return findings

    def _check_generic(self, event: dict) -> list[Finding]:
        """Fallback: scan the raw line for obvious indicators."""
        raw = event.get("_raw", "")
        findings = []
        if _SQLI_RE.search(raw):
            findings.append(Finding(
                rule_id="GENERIC_SQLI",
                severity="HIGH",
                description="SQL injection pattern in log line",
                sample_raw=raw[:200],
                tags=["sqli"],
            ))
        return findings

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _extract_ip(text: str) -> str:
        match = re.search(r'\b(\d{1,3}(?:\.\d{1,3}){3})\b', text)
        return match.group(1) if match else ""
