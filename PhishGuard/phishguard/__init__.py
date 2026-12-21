from __future__ import annotations

import hmac
import logging
import secrets
import time
from collections import defaultdict, deque

from flask import Flask, jsonify, render_template, request, session, abort

from .db import Database
from .jobs import JobManager
from .ml.predict import PhishModel
from .scanner.engine import Scanner
from .settings import load_settings
from .utils import fmt_dt, fmt_date, fmt_time, fmt_duration, STATUS_META


def create_app(settings=None, collectors=None):
    settings = settings or load_settings()
    app = Flask(__name__)
    app.config.update(SECRET_KEY=settings.secret_key, MAX_CONTENT_LENGTH=64 * 1024, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    db = Database(settings.database_path)
    db.init()
    model = PhishModel(settings.model_dir)
    model._load()                                  # warm up (auto-trains bootstrap model if missing/incompatible)
    scanner = Scanner(settings, model, collectors)
    app.extensions["pg"] = {"settings": settings, "db": db, "model": model, "scanner": scanner,
                            "jobs": JobManager(scanner, db, settings.max_concurrent_scans)}

    app.jinja_env.filters.update(dt=fmt_dt, date=fmt_date, time=fmt_time, dur=fmt_duration)
    app.jinja_env.globals.update(STATUS=STATUS_META)

    hits = defaultdict(deque)

    @app.before_request
    def guard():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(24)
        if request.method in ("POST", "DELETE", "PUT", "PATCH"):
            sent = request.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(sent, session.get("csrf", "")):
                abort(403)
        if request.path == "/api/scan" and request.method == "POST":
            q, now = hits[request.remote_addr], time.time()
            while q and now - q[0] > 60:
                q.popleft()
            if len(q) >= settings.rate_limit_per_min:
                return jsonify(error="Too many scan requests. Please wait a minute and try again."), 429
            q.append(now)

    @app.context_processor
    def inject():
        return {"csrf_token": session.get("csrf", "")}

    @app.after_request
    def headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                                                   "font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
        if request.path.startswith("/api/") or request.path.endswith(".pdf"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    from .routes import bp
    app.register_blueprint(bp)

    def wants_json():
        return request.path.startswith("/api/")

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(405)
    @app.errorhandler(413)
    @app.errorhandler(500)
    def err(e):
        code = getattr(e, "code", 500)
        msg = {400: "Bad request.", 403: "Request rejected (security token missing or invalid). Reload the page and try again.",
               404: "The page or scan you requested was not found.", 405: "Method not allowed.", 413: "Request too large.", 500: "Internal server error."}.get(code, "Error")
        if wants_json():
            return jsonify(error=msg), code
        return render_template("error.html", code=code, message=msg), code

    return app
