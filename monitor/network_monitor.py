"""Network connection collection via psutil."""

from __future__ import annotations

from typing import Any

import psutil


_STATUS_MAP = {
    psutil.CONN_ESTABLISHED: "ESTABLISHED",
    psutil.CONN_LISTEN: "LISTEN",
    psutil.CONN_SYN_SENT: "SYN_SENT",
    psutil.CONN_SYN_RECV: "SYN_RECV",
    psutil.CONN_FIN_WAIT1: "FIN_WAIT1",
    psutil.CONN_FIN_WAIT2: "FIN_WAIT2",
    psutil.CONN_TIME_WAIT: "TIME_WAIT",
    psutil.CONN_CLOSE: "CLOSE",
    psutil.CONN_CLOSE_WAIT: "CLOSE_WAIT",
    psutil.CONN_LAST_ACK: "LAST_ACK",
    psutil.CONN_NONE: "NONE",
}


def snapshot() -> list[dict[str, Any]]:
    """Return a list of current TCP/UDP connections with owning process info."""
    conns: list[dict[str, Any]] = []
    try:
        raw = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        # Non-elevated shell on Windows can hit this for some sockets;
        # fall back to per-process enumeration.
        raw = []
        for proc in psutil.process_iter(attrs=["pid"]):
            try:
                raw.extend(proc.connections(kind="inet"))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

    for c in raw:
        try:
            laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""
            raddr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else ""
            proc_name = ""
            if c.pid:
                try:
                    proc_name = psutil.Process(c.pid).name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_name = ""
            conns.append({
                "fd": c.fd,
                "family": "IPv4" if c.family.name == "AF_INET" else "IPv6",
                "type": "TCP" if c.type.name == "SOCK_STREAM" else "UDP",
                "laddr": laddr,
                "raddr": raddr,
                "status": _STATUS_MAP.get(c.status, c.status),
                "pid": c.pid,
                "process": proc_name,
            })
        except Exception:
            continue
    return conns
