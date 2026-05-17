"""Process collection — snapshots running processes via psutil."""

from __future__ import annotations

from typing import Any

import psutil


def snapshot() -> list[dict[str, Any]]:
    """Return a list of currently running processes with key metadata."""
    procs: list[dict[str, Any]] = []
    for p in psutil.process_iter(attrs=["pid", "ppid", "name", "username", "exe", "cmdline", "create_time"]):
        try:
            info = p.info
            procs.append({
                "pid": info.get("pid"),
                "ppid": info.get("ppid"),
                "name": info.get("name") or "",
                "username": info.get("username") or "",
                "exe": info.get("exe") or "",
                "cmdline": " ".join(info.get("cmdline") or []),
                "create_time": info.get("create_time"),
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return procs


def diff(previous: list[dict[str, Any]], current: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (started, stopped) by comparing two snapshots on (pid, create_time)."""
    def key(p: dict[str, Any]) -> tuple[Any, Any]:
        return (p.get("pid"), p.get("create_time"))

    prev_keys = {key(p): p for p in previous}
    curr_keys = {key(p): p for p in current}

    started = [p for k, p in curr_keys.items() if k not in prev_keys]
    stopped = [p for k, p in prev_keys.items() if k not in curr_keys]
    return started, stopped
