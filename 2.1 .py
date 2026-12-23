from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from pathlib import Path
from typing import Any, Iterable


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True)
class LogEvent:
    timestamp: datetime
    source_ip: str
    method: str
    path: str
    status: int
    user_agent: str = ""
    latency_ms: float = 0.0

    @property
    def is_error(self) -> bool:
        return self.status >= 400


@dataclass
class Alert:
    rule: str
    severity: Severity
    source_ip: str
    summary: str
    timestamp: datetime
    evidence: dict[str, Any] = field(default_factory=dict)


SUSPICIOUS_PATTERNS: tuple[tuple[str, re.Pattern[str], Severity], ...] = (
    ("path_traversal", re.compile(r"(\.\./|\.\.\\|%2e%2e)", re.IGNORECASE), Severity.HIGH),
    ("sqli_probe", re.compile(r"(union\s+select|or\s+1=1|sleep\()", re.IGNORECASE), Severity.CRITICAL),
    ("scanner_ua", re.compile(r"(sqlmap|nikto|masscan|nmap)", re.IGNORECASE), Severity.MEDIUM),
)

LOG_LINE_RE = re.compile(
    r"^(?P<ts>\S+)\s+(?P<ip>\S+)\s+(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+"
    r"(?P<status>\d{3})\s+(?P<latency>\d+(?:\.\d+)?)(?:\s+\"(?P<ua>[^\"]*)\")?$"
)


def parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    return ipaddress.ip_address(value)


def parse_log_line(line: str) -> LogEvent | None:
    raw = line.strip()
    if not raw or raw.startswith("#"):
        return None
    match = LOG_LINE_RE.match(raw)
    if not match:
        raise ValueError(f"Malformed log line: {raw!r}")

    ip_obj = parse_ip(match.group("ip"))
    ts = datetime.fromisoformat(match.group("ts").replace("Z", "+00:00"))
    return LogEvent(
        timestamp=ts,
        source_ip=str(ip_obj),
        method=match.group("method"),
        path=match.group("path"),
        status=int(match.group("status")),
        latency_ms=float(match.group("latency")),
        user_agent=match.group("ua") or "",
    )


class TrafficAnalyzer:
    """Sliding-window log analyzer with IP allowlist and alert cooldown."""

    def __init__(
        self,
        window_seconds: int = 60,
        burst_threshold: int = 40,
        auth_fail_threshold: int = 6,
        cooldown_seconds: int = 120,
        allowlist_cidrs: Iterable[str] = (),
    ) -> None:
        self.window = timedelta(seconds=window_seconds)
        self.burst_threshold = burst_threshold
        self.auth_fail_threshold = auth_fail_threshold
        self.cooldown = timedelta(seconds=cooldown_seconds)
        self.allowlist = [ipaddress.ip_network(cidr, strict=False) for cidr in allowlist_cidrs]

        self._ip_windows: dict[str, deque[datetime]] = defaultdict(deque)
        self._auth_fails: dict[str, deque[datetime]] = defaultdict(deque)
        self._last_alert: dict[tuple[str, str], datetime] = {}

        self.alerts: list[Alert] = []
        self.total_events = 0
        self.skipped_allowlisted = 0
        self.latencies: list[float] = []

    def _is_allowlisted(self, ip_str: str) -> bool:
        if not self.allowlist:
            return False
        ip_obj = parse_ip(ip_str)
        return any(ip_obj in net for net in self.allowlist)

    @staticmethod
    def _evict_old(bucket: deque[datetime], now: datetime, window: timedelta) -> None:
        cutoff = now - window
        while bucket and bucket[0] < cutoff:
            bucket.popleft()

    def _emit_alert(
        self,
        rule: str,
        severity: Severity,
        source_ip: str,
        summary: str,
        ts: datetime,
        evidence: dict[str, Any],
    ) -> None:
        key = (rule, source_ip)
        prev = self._last_alert.get(key)
        if prev is not None and (ts - prev) < self.cooldown:
            return
        self._last_alert[key] = ts
        self.alerts.append(
            Alert(
                rule=rule,
                severity=severity,
                source_ip=source_ip,
                summary=summary,
                timestamp=ts,
                evidence=evidence,
            )
        )

    def ingest(self, event: LogEvent) -> None:
        if self._is_allowlisted(event.source_ip):
            self.skipped_allowlisted += 1
            return

        self.total_events += 1
        self.latencies.append(event.latency_ms)

        ip_q = self._ip_windows[event.source_ip]
        ip_q.append(event.timestamp)
        self._evict_old(ip_q, event.timestamp, self.window)
        if len(ip_q) >= self.burst_threshold:
            self._emit_alert(
                rule="request_burst",
                severity=Severity.MEDIUM,
                source_ip=event.source_ip,
                summary=f"{len(ip_q)} requests within {int(self.window.total_seconds())}s",
                ts=event.timestamp,
                evidence={"path": event.path, "count": len(ip_q)},
            )

        if event.path.startswith("/login") and event.status in (401, 403):
            auth_q = self._auth_fails[event.source_ip]
            auth_q.append(event.timestamp)
            self._evict_old(auth_q, event.timestamp, self.window)
            if len(auth_q) >= self.auth_fail_threshold:
                self._emit_alert(
                    rule="auth_brute_force",
                    severity=Severity.HIGH,
                    source_ip=event.source_ip,
                    summary=f"{len(auth_q)} failed auth attempts in window",
                    ts=event.timestamp,
                    evidence={"count": len(auth_q)},
                )

        haystack = f"{event.path} {event.user_agent}"
        for rule_name, pattern, severity in SUSPICIOUS_PATTERNS:
            if pattern.search(haystack):
                self._emit_alert(
                    rule=rule_name,
                    severity=severity,
                    source_ip=event.source_ip,
                    summary=f"Matched {rule_name} on {event.path}",
                    ts=event.timestamp,
                    evidence={"status": event.status, "user_agent": event.user_agent},
                )

    def ingest_stream(self, lines: Iterable[str]) -> None:
        for line in lines:
            event = parse_log_line(line)
            if event is not None:
                self.ingest(event)

    def report(self) -> dict[str, Any]:
        sorted_lat = sorted(self.latencies)
        p95 = sorted_lat[int(0.95 * (len(sorted_lat) - 1))] if sorted_lat else 0.0
        by_severity: dict[str, int] = defaultdict(int)
        for alert in self.alerts:
            by_severity[alert.severity.value] += 1

        return {
            "total_events": self.total_events,
            "skipped_allowlisted": self.skipped_allowlisted,
            "latency_p95_ms": round(p95, 2),
            "alert_count": len(self.alerts),
            "alerts_by_severity": dict(by_severity),
            "alerts": [
                {**asdict(a), "severity": a.severity.value, "timestamp": a.timestamp.isoformat()}
                for a in self.alerts
            ],
        }

    def to_markdown(self) -> str:
        data = self.report()
        lines = [
            "# PulseGuard Report",
            "",
            f"- Total events: {data['total_events']}",
            f"- Skipped allowlisted: {data['skipped_allowlisted']}",
            f"- Latency p95 (ms): {data['latency_p95_ms']}",
            f"- Alerts: {data['alert_count']}",
            "",
            "| Severity | Rule | Source IP | Summary |",
            "| --- | --- | --- | --- |",
        ]
        for alert in self.alerts:
            lines.append(
                f"| {alert.severity.value} | {alert.rule} | {alert.source_ip} | {alert.summary} |"
            )
        return "\n".join(lines) + "\n"


SAMPLE_LOGS = [
    '2026-12-23T12:00:00Z 203.0.113.9 POST /login 401 18.2 "curl/8.0"',
    '2026-12-23T12:00:05Z 203.0.113.9 POST /login 401 16.4 "curl/8.0"',
    '2026-12-23T12:00:10Z 203.0.113.9 POST /login 401 19.1 "curl/8.0"',
    '2026-12-23T12:00:15Z 10.0.0.5 GET /health 200 2.1 "kube-probe/1.30"',
    '2026-12-23T12:00:20Z 203.0.113.9 GET /items?id=1%20UNION%20SELECT%201 400 42.5 "sqlmap/1.7"',
    '2026-12-23T12:00:25Z 198.51.100.4 GET /../../etc/passwd 404 9.3 "Mozilla/5.0"',
]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pulseguard", description="Local log anomaly analyzer")
    parser.add_argument("logfile", nargs="?", type=Path, help="Path to log file (or '-' for stdin)")
    parser.add_argument("--demo", action="store_true", help="Run against built-in sample logs")
    parser.add_argument("--window", type=int, default=60, help="Sliding window in seconds")
    parser.add_argument("--burst", type=int, default=40, help="Burst threshold per IP")
    parser.add_argument("--cooldown", type=int, default=120, help="Alert cooldown in seconds")
    parser.add_argument("--allow", action="append", default=[], help="Allowlisted CIDR (repeatable)")
    parser.add_argument("--format", choices=("json", "md"), default="json", help="Output format")
    parser.add_argument("--out", type=Path, help="Optional output file path")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    analyzer = TrafficAnalyzer(
        window_seconds=args.window,
        burst_threshold=args.burst,
        cooldown_seconds=args.cooldown,
        allowlist_cidrs=args.allow,
    )

    if args.demo or args.logfile is None:
        analyzer.ingest_stream(SAMPLE_LOGS)
    elif str(args.logfile) == "-":
        analyzer.ingest_stream(sys.stdin)
    else:
        if not args.logfile.exists():
            print(f"File not found: {args.logfile}", file=sys.stderr)
            return 2
        with args.logfile.open("r", encoding="utf-8") as fh:
            analyzer.ingest_stream(fh)

    rendered = analyzer.to_markdown() if args.format == "md" else json.dumps(analyzer.report(), indent=2)
    if args.out:
        args.out.write_text(rendered, encoding="utf-8")
    print(rendered, end="" if rendered.endswith("\n") else "\n")
    return 1 if analyzer.alerts else 0


if __name__ == "__main__":
    raise SystemExit(main())
