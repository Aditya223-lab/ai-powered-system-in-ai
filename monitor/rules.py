"""Detection rules.

Each ``evaluate_*`` function consumes raw collector output and emits zero
or more alerts. Rules are intentionally simple and conservative — the
goal is to make the alerting layer transparent and tweakable.

Severities: ``low``, ``medium``, ``high``.
"""

from __future__ import annotations

import os
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from config import (
    AUTH_BRUTEFORCE_THRESHOLD,
    AUTH_BRUTEFORCE_WINDOW_SECONDS,
    SUSPICIOUS_PORTS,
    SUSPICIOUS_PROCESSES,
)


Alert = dict[str, Any]


# Sliding window of recent failed logons, keyed by source IP.
_recent_failures: dict[str, deque[datetime]] = defaultdict(deque)

# Names of "trusted" directories where executables are normal.
_TRUSTED_EXE_DIRS = {
    "c:\\windows\\system32",
    "c:\\windows\\syswow64",
    "c:\\program files",
    "c:\\program files (x86)",
    "/usr/bin",
    "/usr/sbin",
    "/bin",
    "/sbin",
    "/usr/local/bin",
}


def _exe_in_trusted_location(exe: str) -> bool:
    if not exe:
        return True
    exe_l = exe.lower().replace("/", os.sep).replace("\\", os.sep)
    for trusted in _TRUSTED_EXE_DIRS:
        t = trusted.replace("/", os.sep).replace("\\", os.sep)
        if exe_l.startswith(t):
            return True
    return False


def evaluate_started_processes(started: list[dict[str, Any]]) -> list[Alert]:
    alerts: list[Alert] = []
    for proc in started:
        name = (proc.get("name") or "").lower()
        exe = proc.get("exe") or ""

        if name in SUSPICIOUS_PROCESSES:
            alerts.append({
                "severity": "medium",
                "rule": "suspicious_process_name",
                "title": f"Suspicious process started: {name}",
                "detail": f"PID {proc.get('pid')} user={proc.get('username')} cmd={proc.get('cmdline')[:200]}",
                "data": proc,
            })
            continue

        # Executable launched from an unusual location (temp/downloads).
        exe_l = exe.lower()
        if exe and not _exe_in_trusted_location(exe):
            if any(seg in exe_l for seg in ("\\temp\\", "/tmp/", "\\downloads\\", "\\appdata\\local\\temp\\")):
                alerts.append({
                    "severity": "medium",
                    "rule": "process_from_temp_location",
                    "title": f"Process launched from temp/download location: {name}",
                    "detail": f"PID {proc.get('pid')} exe={exe}",
                    "data": proc,
                })

    return alerts


def evaluate_connections(connections: list[dict[str, Any]]) -> list[Alert]:
    alerts: list[Alert] = []
    seen_keys: set[str] = set()
    for c in connections:
        if c.get("status") not in {"ESTABLISHED", "SYN_SENT"}:
            continue
        raddr = c.get("raddr") or ""
        if not raddr or ":" not in raddr:
            continue
        try:
            port = int(raddr.rsplit(":", 1)[1])
        except ValueError:
            continue
        if port in SUSPICIOUS_PORTS:
            key = f"{c.get('pid')}:{raddr}"
            if key in seen_keys:
                continue
            seen_keys.add(key)
            alerts.append({
                "severity": "high",
                "rule": "connection_to_suspicious_port",
                "title": f"Outbound connection to suspicious port {port}",
                "detail": f"{c.get('process')} (pid={c.get('pid')}) -> {raddr}",
                "data": c,
            })
    return alerts


def evaluate_file_changes(changes: dict[str, list[dict[str, Any]]]) -> list[Alert]:
    alerts: list[Alert] = []
    for change in changes.get("modified", []):
        path = change.get("path", "")
        alerts.append({
            "severity": "medium" if _is_sensitive_path(path) else "low",
            "rule": "file_modified",
            "title": f"File modified: {Path(path).name}",
            "detail": f"{path}",
            "data": change,
        })
    for change in changes.get("created", []):
        alerts.append({
            "severity": "low",
            "rule": "file_created",
            "title": f"File created: {Path(change.get('path', '')).name}",
            "detail": f"{change.get('path', '')}",
            "data": change,
        })
    for change in changes.get("deleted", []):
        alerts.append({
            "severity": "medium",
            "rule": "file_deleted",
            "title": f"File deleted: {Path(change.get('path', '')).name}",
            "detail": f"{change.get('path', '')}",
            "data": change,
        })
    return alerts


def _is_sensitive_path(path: str) -> bool:
    pl = path.lower()
    return any(needle in pl for needle in (
        ".env", "credentials", "secrets", "id_rsa", "private", "config",
    ))


def evaluate_auth_events(auth_events: list[dict[str, Any]]) -> list[Alert]:
    alerts: list[Alert] = []
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(seconds=AUTH_BRUTEFORCE_WINDOW_SECONDS)

    for ev in auth_events:
        source = ev.get("source_ip") or "unknown"
        target = ev.get("target_user") or "unknown"

        # Single failed-login event — low severity.
        alerts.append({
            "severity": "low",
            "rule": "failed_logon",
            "title": f"Failed logon for {target}",
            "detail": f"source={source} logon_type={ev.get('logon_type')}",
            "data": ev,
        })

        # Track for brute-force detection.
        bucket = _recent_failures[source]
        bucket.append(now)
        while bucket and bucket[0] < cutoff:
            bucket.popleft()

        if len(bucket) >= AUTH_BRUTEFORCE_THRESHOLD:
            alerts.append({
                "severity": "high",
                "rule": "auth_bruteforce",
                "title": f"Possible brute-force from {source}",
                "detail": f"{len(bucket)} failed logons in the last "
                          f"{AUTH_BRUTEFORCE_WINDOW_SECONDS}s",
                "data": {"source": source, "count": len(bucket)},
            })
            bucket.clear()  # Avoid re-alerting on the same burst.

    return alerts
