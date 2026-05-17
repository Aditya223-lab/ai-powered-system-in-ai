# Cyber Monitor

A lightweight host security monitoring system for Windows (also runs on Linux/macOS with graceful degradation). It continuously inspects local processes, network connections, file integrity in watched directories, and authentication events, applies a set of detection rules, and surfaces alerts on a Flask web dashboard.

Built for personal lab use, cybersecurity learning, and as a portfolio project. Not a replacement for a production EDR.

## Features

- **Process monitor** — snapshots running processes, flags suspicious binaries (LOLBins, unusual paths, high-privilege spawn).
- **Network monitor** — lists established TCP/UDP connections, flags connections to non-standard ports or unusual remote peers.
- **File integrity monitor (FIM)** — hashes files in configured watch directories, alerts on create / modify / delete.
- **Authentication monitor** — on Windows reads the Security event log for failed logins (4625) and detects brute-force patterns. On Linux/macOS this module is skipped.
- **Rule engine** — simple, extensible rules in `monitor/rules.py` that score events and turn them into alerts with severity.
- **Web dashboard** — Flask app with pages for overview, alerts, events, processes, and connections. Auto-refreshes.
- **SQLite storage** — zero-config local database in `data/monitor.db`.

## Screenshots

The dashboard exposes:

- `/` — Overview with alert counts by severity, recent activity.
- `/alerts` — Full alert history, filterable by severity.
- `/events` — Raw event stream from all collectors.
- `/processes` — Current process snapshot.
- `/connections` — Current network connection snapshot.

## Requirements

- Python 3.10+
- Windows 10/11 recommended (full feature set). Linux/macOS work but `auth_monitor` is disabled.
- For Windows auth-log reading: `pywin32` (installed via `requirements.txt`).
- Admin/elevated shell **not required**, but reading some processes / event logs may be restricted without it.

## Install

```powershell
git clone https://github.com/<your-user>/cyber-monitor.git
cd cyber-monitor
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Run

```powershell
python run.py
```

Then open <http://127.0.0.1:5000> in a browser. The background scheduler starts automatically and begins collecting on first request.

To run only the collectors (no web UI):

```powershell
python run.py --no-web
```

## Configuration

Edit `config.py`:

- `WATCH_DIRS` — list of directories the FIM should hash and watch.
- `SCAN_INTERVAL_SECONDS` — how often process/network collectors run.
- `FIM_INTERVAL_SECONDS` — how often the integrity check runs.
- `SUSPICIOUS_PROCESSES` — names to flag (LOLBins, etc.).
- `SUSPICIOUS_PORTS` — remote ports to flag on outbound connections.

## Project Layout

```
cyber-monitor/
├── run.py                  entry point
├── config.py               configuration
├── monitor/                collection + detection engine
│   ├── database.py
│   ├── process_monitor.py
│   ├── network_monitor.py
│   ├── file_monitor.py
│   ├── auth_monitor.py
│   ├── rules.py
│   └── scheduler.py
├── web/                    Flask app
│   ├── app.py
│   └── routes.py
├── templates/              Jinja2 templates
├── static/                 CSS + JS
└── data/                   SQLite database (gitignored)
```

## Security Notes

This tool is intended for use on **your own systems** or systems you are authorized to monitor. It does not perform any offensive actions. The detection rules are intentionally simple and meant as a starting point — tune them for your environment before treating the alerts as authoritative.

## License

MIT — see [LICENSE](LICENSE).
