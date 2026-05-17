"""Flask application factory."""

from __future__ import annotations

from pathlib import Path

from flask import Flask

from web.routes import bp


def create_app() -> Flask:
    base = Path(__file__).resolve().parent.parent
    app = Flask(
        __name__,
        template_folder=str(base / "templates"),
        static_folder=str(base / "static"),
    )
    app.register_blueprint(bp)
    return app
