"""Cyber Monitor entry point.

Usage:
    python run.py             # Start collectors + Flask dashboard
    python run.py --no-web    # Collectors only (CLI / headless)

Press Ctrl+C to stop.
"""

from __future__ import annotations

import argparse
import logging
import signal
import sys
import time

from config import WEB_HOST, WEB_PORT
from monitor import scheduler
from monitor.database import init_db


def _configure_logging() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-5s %(name)s :: %(message)s",
        datefmt="%H:%M:%S",
    )


def _install_signal_handlers() -> None:
    def handle(signum, frame):  # noqa: ARG001
        print("\nShutting down...")
        scheduler.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, handle)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, handle)


def main() -> None:
    parser = argparse.ArgumentParser(description="Cyber Monitor")
    parser.add_argument("--no-web", action="store_true",
                        help="Run collectors only, no web dashboard")
    parser.add_argument("--host", default=WEB_HOST)
    parser.add_argument("--port", type=int, default=WEB_PORT)
    args = parser.parse_args()

    _configure_logging()
    _install_signal_handlers()
    init_db()
    scheduler.start()

    if args.no_web:
        logging.info("Headless mode — collectors running, Ctrl+C to stop")
        try:
            while True:
                time.sleep(60)
        except KeyboardInterrupt:
            scheduler.stop()
        return

    # Import here so a --no-web run doesn't require Flask to import successfully.
    from web.app import create_app

    app = create_app()
    logging.info("Dashboard: http://%s:%s", args.host, args.port)
    # use_reloader=False because the reloader spawns a child process and we'd
    # end up with two scheduler threads.
    app.run(host=args.host, port=args.port, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
