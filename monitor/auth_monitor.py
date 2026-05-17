"""Authentication event monitor (Windows-only).

Reads the Security event log for event ID 4625 (failed logon) using
``pywin32``. On non-Windows hosts, the collector is inert: ``poll()``
returns an empty list and the scheduler skips it.

State (last-read record number) is kept in-memory so we only report
new failures between calls.
"""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from typing import Any

_AVAILABLE = False
_last_record: int = 0

if sys.platform == "win32":
    try:
        import win32evtlog  # type: ignore
        import win32evtlogutil  # type: ignore  # noqa: F401
        _AVAILABLE = True
    except ImportError:
        _AVAILABLE = False


def available() -> bool:
    return _AVAILABLE


def poll() -> list[dict[str, Any]]:
    """Return newly observed failed-logon events since the previous call.

    On non-Windows hosts or if pywin32 is missing, returns an empty list.
    """
    global _last_record

    if not _AVAILABLE:
        return []

    events: list[dict[str, Any]] = []
    server = None  # local machine
    log_type = "Security"

    try:
        handle = win32evtlog.OpenEventLog(server, log_type)
    except Exception:
        # Reading the Security log usually needs admin; degrade silently.
        return []

    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    highest_seen = _last_record

    try:
        while True:
            records = win32evtlog.ReadEventLog(handle, flags, 0)
            if not records:
                break

            stop = False
            for rec in records:
                if rec.RecordNumber <= _last_record:
                    stop = True
                    break
                if rec.EventID & 0xFFFF != 4625:
                    continue

                highest_seen = max(highest_seen, rec.RecordNumber)
                strings = rec.StringInserts or []
                # Layout of 4625 string inserts varies by Windows version;
                # pull out what we can without crashing if a slot is missing.
                target_user = strings[5] if len(strings) > 5 else ""
                source_ip = strings[19] if len(strings) > 19 else ""
                logon_type = strings[10] if len(strings) > 10 else ""

                events.append({
                    "event_id": 4625,
                    "record_number": rec.RecordNumber,
                    "timestamp": rec.TimeGenerated.Format() if hasattr(rec.TimeGenerated, "Format")
                                  else datetime.now(timezone.utc).isoformat(),
                    "target_user": target_user,
                    "source_ip": source_ip,
                    "logon_type": logon_type,
                })

            if stop:
                break
    finally:
        try:
            win32evtlog.CloseEventLog(handle)
        except Exception:
            pass

    if highest_seen > _last_record:
        _last_record = highest_seen
    return events
