"""Background scheduler that drives the collectors and rule engine.

Runs in a single daemon thread. Each collector has its own cadence
(see ``config.py``); the loop wakes up every second and runs whichever
collectors are due.

The scheduler is idempotent: ``start()`` is safe to call multiple times,
only the first call spawns a thread.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any

from config import (
    AUTH_INTERVAL_SECONDS,
    FIM_INTERVAL_SECONDS,
    SCAN_INTERVAL_SECONDS,
)
from monitor import auth_monitor, file_monitor, network_monitor, process_monitor, rules
from monitor.database import bulk_record_events, init_db, record_alert, record_event


log = logging.getLogger("cyber-monitor.scheduler")

_thread: threading.Thread | None = None
_stop_event = threading.Event()


def _emit_alerts(alerts: list[dict[str, Any]]) -> None:
    for a in alerts:
        record_alert(
            severity=a["severity"],
            rule=a["rule"],
            title=a["title"],
            detail=a["detail"],
            data=a.get("data") or {},
        )


def _run_loop() -> None:
    log.info("scheduler thread started")
    init_db()

    last_process_scan = 0.0
    last_fim_scan = 0.0
    last_auth_scan = 0.0
    previous_processes: list[dict[str, Any]] = []

    # Prime the process snapshot so the very first diff doesn't flag
    # every running process as "started".
    try:
        previous_processes = process_monitor.snapshot()
        record_event("process", "baseline", f"Initial snapshot: {len(previous_processes)} processes")
    except Exception as exc:  # pragma: no cover - defensive
        log.exception("initial process snapshot failed: %s", exc)

    while not _stop_event.is_set():
        now = time.time()

        if now - last_process_scan >= SCAN_INTERVAL_SECONDS:
            last_process_scan = now
            try:
                current = process_monitor.snapshot()
                started, stopped = process_monitor.diff(previous_processes, current)
                previous_processes = current

                bulk_record_events(
                    ("process", "started", f"{p.get('name')} (pid {p.get('pid')})", p)
                    for p in started
                )
                bulk_record_events(
                    ("process", "stopped", f"{p.get('name')} (pid {p.get('pid')})", p)
                    for p in stopped
                )

                connections = network_monitor.snapshot()
                record_event("network", "snapshot", f"{len(connections)} connections",
                             {"count": len(connections)})

                _emit_alerts(rules.evaluate_started_processes(started))
                _emit_alerts(rules.evaluate_connections(connections))
            except Exception as exc:
                log.exception("process/network scan failed: %s", exc)
                record_event("scheduler", "error", f"process/network scan failed: {exc}")

        if now - last_fim_scan >= FIM_INTERVAL_SECONDS:
            last_fim_scan = now
            try:
                changes = file_monitor.scan()
                summary = (f"created={len(changes['created'])} "
                           f"modified={len(changes['modified'])} "
                           f"deleted={len(changes['deleted'])}")
                record_event("file", "scan", summary, changes)
                _emit_alerts(rules.evaluate_file_changes(changes))
            except Exception as exc:
                log.exception("file scan failed: %s", exc)
                record_event("scheduler", "error", f"file scan failed: {exc}")

        if now - last_auth_scan >= AUTH_INTERVAL_SECONDS:
            last_auth_scan = now
            if auth_monitor.available():
                try:
                    auth_events = auth_monitor.poll()
                    if auth_events:
                        bulk_record_events(
                            ("auth", "failed_logon",
                             f"{ev.get('target_user')} from {ev.get('source_ip')}", ev)
                            for ev in auth_events
                        )
                        _emit_alerts(rules.evaluate_auth_events(auth_events))
                except Exception as exc:
                    log.exception("auth poll failed: %s", exc)
                    record_event("scheduler", "error", f"auth poll failed: {exc}")

        _stop_event.wait(1.0)

    log.info("scheduler thread exiting")


def start() -> None:
    global _thread
    if _thread is not None and _thread.is_alive():
        return
    _stop_event.clear()
    _thread = threading.Thread(target=_run_loop, name="cyber-monitor-scheduler", daemon=True)
    _thread.start()


def stop() -> None:
    _stop_event.set()
    if _thread is not None:
        _thread.join(timeout=5.0)
