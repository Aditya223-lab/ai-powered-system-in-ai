"""Central configuration for Cyber Monitor.

Edit the values below to tune what the system watches and how often.
Paths are platform-aware: defaults pick something sensible for Windows,
falling back to a per-user temp dir elsewhere.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)

DATABASE_PATH = DATA_DIR / "monitor.db"
BASELINE_PATH = DATA_DIR / "baseline.json"

# How often each collector runs (seconds).
SCAN_INTERVAL_SECONDS = 15
FIM_INTERVAL_SECONDS = 60
AUTH_INTERVAL_SECONDS = 30

# How many events to keep in the database before old rows are pruned.
MAX_EVENTS = 10_000
MAX_ALERTS = 5_000

# Web server.
WEB_HOST = "127.0.0.1"
WEB_PORT = 5000

# Directories to monitor for file integrity. Defaults are conservative.
# Add any directory you care about: source code folders, config dirs, etc.
if sys.platform == "win32":
    _default_watch = [
        str(Path(os.environ.get("USERPROFILE", "C:\\")) / "Documents"),
    ]
else:
    _default_watch = [str(Path.home() / "Documents")]

WATCH_DIRS = [p for p in _default_watch if Path(p).exists()]

# File extensions to include in FIM. Empty set means "all files".
FIM_INCLUDE_EXTENSIONS: set[str] = {
    ".py", ".js", ".ts", ".html", ".css", ".json", ".yaml", ".yml",
    ".ini", ".conf", ".cfg", ".env", ".sh", ".ps1", ".bat", ".cmd",
    ".exe", ".dll", ".sys",
}

# Maximum file size (bytes) to hash. Skips anything larger.
FIM_MAX_FILE_BYTES = 20 * 1024 * 1024  # 20 MB

# --- Detection tuning ---------------------------------------------------

# Process names that often appear in living-off-the-land attacks. The rule
# engine flags these when they show up; this does NOT mean they're malicious,
# just worth a look.
SUSPICIOUS_PROCESSES: set[str] = {
    "mshta.exe", "regsvr32.exe", "rundll32.exe", "wscript.exe", "cscript.exe",
    "certutil.exe", "bitsadmin.exe", "psexec.exe", "powershell_ise.exe",
    "ncat.exe", "nc.exe", "mimikatz.exe",
}

# Remote ports we consider noteworthy for outbound connections.
SUSPICIOUS_PORTS: set[int] = {
    23,    # telnet
    2323,  # alt telnet (Mirai)
    4444,  # metasploit default
    5555,  # adb
    6667,  # IRC (legacy C2)
    31337, # elite
}

# Threshold for failed-login brute-force detection (Windows).
# N failures from the same source within WINDOW seconds → high-severity alert.
AUTH_BRUTEFORCE_THRESHOLD = 5
AUTH_BRUTEFORCE_WINDOW_SECONDS = 300
