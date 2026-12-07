import os

from flask import Flask, g

from .auth import auth_bp
from .api import api_bp
from .db import init_db


def create_app(config=None):
    app = Flask(__name__)
    app.json.ensure_ascii = False
    app.config["DATABASE"] = os.environ.get("DATABASE", "app.db")
    # Секрет для подписи JWT берётся из переменной окружения, а не из кода
    app.config["JWT_SECRET"] = os.environ.get("JWT_SECRET", "")
    app.config["JWT_EXPIRES_MINUTES"] = 30
    if config:
        app.config.update(config)
    if not app.config["JWT_SECRET"]:
        raise RuntimeError("Не задана переменная окружения JWT_SECRET")

    app.register_blueprint(auth_bp)
    app.register_blueprint(api_bp)

    @app.teardown_appcontext
    def close_db(_exc):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Content-Security-Policy"] = "default-src 'none'"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    with app.app_context():
        init_db()
    return app
