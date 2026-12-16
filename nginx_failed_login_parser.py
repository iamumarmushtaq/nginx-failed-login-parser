"""nginx-failed-login-parser: find failed logins and brute-force bursts in local Nginx access logs."""
from __future__ import annotations

import argparse
import gzip
import json
import re
import sys
from collections import Counter, defaultdict, deque
from datetime import datetime

__version__ = "0.1.0"

LINE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" (?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)
LOGIN_PATH = re.compile(r"(login|signin|sign-in|logon|auth|session|wp-login\.php|xmlrpc\.php|/admin)", re.I)


def parse_line(line: str) -> dict | None:
    m = LINE.match(line)
    if not m:
        return None
    d = m.groupdict()
    try:
        d["ts"] = datetime.strptime(d["time"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    d["status"] = int(d["status"])
    return d


def is_failed_login(r: dict) -> bool:
    """401/403 anywhere, or a POST to a login-looking path that was refused or rate limited."""
    if r["status"] in (401, 403):
        return True
    return r["method"] == "POST" and bool(LOGIN_PATH.search(r["path"])) and r["status"] in (400, 429)


def find_bursts(failures: list[dict], threshold: int, window: int) -> list[dict]:
    """Per IP, the first moment `threshold` failures land inside `window` seconds."""
    per_ip: dict[str, list[datetime]] = defaultdict(list)
    for r in failures:
        per_ip[r["ip"]].append(r["ts"])
    bursts = []
    for ip, times in per_ip.items():
        times.sort()
        q: deque[datetime] = deque()
        peak, start = 0, None
        for t in times:
            q.append(t)
            while (t - q[0]).total_seconds() > window:
                q.popleft()
            if len(q) > peak:
                peak, start = len(q), q[0]
        if peak >= threshold:
            bursts.append({"ip": ip, "failures_in_window": peak, "window_seconds": window,
                           "starting": start.isoformat(), "total_failures": len(times)})
    return sorted(bursts, key=lambda b: -b["failures_in_window"])


def analyse(lines, threshold: int = 5, window: int = 60, top: int = 5) -> dict:
    total = skipped = 0
    failures = []
    for line in lines:
        if not line.strip():
            continue
        total += 1
        r = parse_line(line)
        if r is None:
            skipped += 1
        elif is_failed_login(r):
            failures.append(r)
    return {
        "lines": total,
        "unparsed": skipped,
        "failed_logins": len(failures),
        "top_ips": Counter(r["ip"] for r in failures).most_common(top),
        "top_paths": Counter(r["path"].split("?")[0] for r in failures).most_common(top),
        "status_codes": dict(sorted(Counter(r["status"] for r in failures).items())),
        "bursts": find_bursts(failures, threshold, window),
    }


def _open(path: str):
    if path == "-":
        return sys.stdin
    opener = gzip.open if path.endswith(".gz") else open
    return opener(path, "rt", encoding="utf-8", errors="replace")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="nginx-failed-login-parser", description=__doc__)
    p.add_argument("logs", nargs="+", help="access.log files (.gz ok), or - for stdin")
    p.add_argument("--threshold", type=int, default=5, help="failures from one IP that count as a burst (default 5)")
    p.add_argument("--window", type=int, default=60, help="burst window in seconds (default 60)")
    p.add_argument("--top", type=int, default=5)
    p.add_argument("--json", action="store_true")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)

    lines: list[str] = []
    try:
        for path in a.logs:
            with _open(path) as fh:
                lines.extend(fh)
    except OSError as exc:
        print(f"nginx-failed-login-parser: {exc}", file=sys.stderr)
        return 2
    rep = analyse(lines, a.threshold, a.window, a.top)
    if a.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"Parsed {rep['lines'] - rep['unparsed']}/{rep['lines']} lines, {rep['failed_logins']} failed logins")
        print("Status codes: " + (", ".join(f"{k} x{v}" for k, v in rep["status_codes"].items()) or "none"))
        print("\nTop source IPs")
        for ip, n in rep["top_ips"]:
            print(f"  {n:>5}  {ip}")
        print("\nMost targeted paths")
        for path, n in rep["top_paths"]:
            print(f"  {n:>5}  {path}")
        print(f"\nBursts ({a.threshold}+ failures within {a.window}s)")
        if not rep["bursts"]:
            print("  none")
        for b in rep["bursts"]:
            print(f"  ! {b['ip']}: {b['failures_in_window']} failures from {b['starting']} ({b['total_failures']} total)")
    return 1 if rep["bursts"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
