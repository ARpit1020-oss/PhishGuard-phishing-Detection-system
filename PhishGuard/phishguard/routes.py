from __future__ import annotations

import csv
import io
from pathlib import Path

from flask import Blueprint, current_app, jsonify, render_template, request, send_file, Response, abort

from .reports.pdf import build_pdf
from .scanner.urltools import parse_url, URLValidationError
from .utils import fmt_dt, STATUS_META

bp = Blueprint("main", __name__)


def pg():
    return current_app.extensions["pg"]


@bp.get("/")
def dashboard():
    db = pg()["db"]
    return render_template("dashboard.html", stats=db.stats(), recent=db.list_scans(page=1, per_page=8)[0], activity=db.activity(10), active="dashboard")


@bp.get("/scan")
def scan_page():
    return render_template("scan.html", active="scan", prefill=request.args.get("url", "")[:2048], autostart=request.args.get("autostart") == "1", resume=None)


@bp.post("/api/scan")
def api_scan():
    data = request.get_json(silent=True) or {}
    try:
        parse_url(data.get("url"))           # validate before queueing so the user gets an immediate, precise error
    except URLValidationError as exc:
        return jsonify(error=str(exc)), 400
    scan_id = pg()["jobs"].submit(data["url"])
    return jsonify(scan_id=scan_id, status_url=f"/api/scan/{scan_id}/status", result_url=f"/scan/{scan_id}"), 202


@bp.get("/api/scan/<scan_id>/status")
def api_status(scan_id):
    st = pg()["jobs"].status(scan_id)
    if st is None:
        if pg()["db"].scan_id_exists(scan_id):
            return jsonify(scan_id=scan_id, state="completed", progress=100, steps=[], error=None)
        return jsonify(error="Unknown scan."), 404
    return jsonify(st)


@bp.get("/scan/<scan_id>")
def result(scan_id):
    scan = pg()["db"].get_scan(scan_id)
    if scan:
        return render_template("result.html", s=scan, active="scan")
    st = pg()["jobs"].status(scan_id)
    if st and st["state"] in ("queued", "running"):
        return render_template("scan.html", active="scan", prefill="", autostart=False, resume=scan_id)
    abort(404)


@bp.get("/scan/<scan_id>/report")
def report(scan_id):
    scan = pg()["db"].get_scan(scan_id)
    if not scan:
        abort(404)
    return render_template("report.html", s=scan, active="history")


@bp.get("/scan/<scan_id>/report.pdf")
def report_pdf(scan_id):
    db, st = pg()["db"], pg()["settings"]
    scan = db.get_scan(scan_id)
    if not scan:
        abort(404)
    path = Path(st.report_dir) / f"{scan_id}.pdf"
    if not path.exists():
        from datetime import datetime, timezone
        data = build_pdf(scan, datetime.now(timezone.utc).isoformat(timespec="seconds"))
        path.write_bytes(data)
        db.record_report(scan_id, path.name, len(data))
    return send_file(path, mimetype="application/pdf", as_attachment=True, download_name=f"PhishGuard-Report-{scan_id}.pdf")


@bp.route("/api/scan/<scan_id>", methods=["DELETE"])
def api_delete(scan_id):
    files = pg()["db"].delete_scan(scan_id)
    pg()["jobs"].forget(scan_id)
    if files is None:
        return jsonify(error="Scan not found."), 404
    for name in files + [f"{scan_id}.pdf"]:
        p = Path(pg()["settings"].report_dir) / Path(name).name      # basename only - no path traversal
        if p.exists():
            p.unlink()
    return jsonify(deleted=scan_id)


@bp.get("/history")
def history():
    q = request.args.get("q", "").strip()[:200]
    status = request.args.get("status", "").upper()
    page = max(1, request.args.get("page", 1, type=int) or 1)
    rows, total = pg()["db"].list_scans(q, status, page, 12)
    pages = max(1, -(-total // 12))
    return render_template("history.html", rows=rows, total=total, page=page, pages=pages, q=q, status=status, active="history")


@bp.get("/history/export.csv")
def export_csv():
    rows = pg()["db"].export_rows(request.args.get("q", "").strip()[:200], request.args.get("status", "").upper())
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["scan_id", "url", "domain", "ip_address", "status", "risk_score", "confidence", "completed_at", "duration_ms", "sample_data"])
    for r in rows:
        # prefix cells that could be interpreted as spreadsheet formulas (CSV injection)
        url = ("'" + r["url"]) if r["url"][:1] in "=+-@" else r["url"]
        w.writerow([r["scan_id"], url, r["domain"], r["ip_address"] or "", r["status"], r["risk_score"], r["confidence"], r["completed_at"], r["duration_ms"], "yes" if r["is_sample"] else "no"])
    return Response(out.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=phishguard-history.csv"})


@bp.get("/model")
def model_page():
    s = pg()["settings"]
    return render_template("model.html", m=pg()["model"].info(), intel=s.intel_configured(), active="model")
