"""SQLite persistence. Schema: scans 1-N scan_findings / scan_checks, 1-1 scan_details, 1-N reports; activity_log."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id TEXT NOT NULL UNIQUE,
  url TEXT NOT NULL,
  normalized_url TEXT NOT NULL,
  domain TEXT NOT NULL,
  registered_domain TEXT,
  ip_address TEXT,
  status TEXT NOT NULL CHECK (status IN ('SAFE','DANGER','SUSPICIOUS','UNKNOWN')),
  risk_score INTEGER NOT NULL,
  confidence INTEGER NOT NULL,
  rule_score INTEGER,
  ml_probability REAL,
  coverage REAL,
  summary TEXT,
  initiated_at TEXT NOT NULL,
  analysis_started_at TEXT,
  completed_at TEXT NOT NULL,
  duration_ms INTEGER,
  is_sample INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status);
CREATE INDEX IF NOT EXISTS idx_scans_completed ON scans(completed_at);
CREATE INDEX IF NOT EXISTS idx_scans_domain ON scans(domain);
CREATE TABLE IF NOT EXISTS scan_findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_pk INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  indicator_id TEXT, tag TEXT, category TEXT, title TEXT NOT NULL, detail TEXT,
  severity TEXT, points INTEGER, evidence TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON scan_findings(scan_pk);
CREATE TABLE IF NOT EXISTS scan_checks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_pk INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  check_key TEXT, label TEXT, status TEXT, detail TEXT, started_at TEXT, completed_at TEXT, duration_ms INTEGER
);
CREATE TABLE IF NOT EXISTS scan_details (
  scan_pk INTEGER PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
  json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_pk INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  report_id TEXT NOT NULL UNIQUE,
  generated_at TEXT NOT NULL,
  file_name TEXT NOT NULL,
  file_size INTEGER
);
CREATE TABLE IF NOT EXISTS activity_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  event_type TEXT NOT NULL,
  message TEXT NOT NULL,
  scan_id TEXT
);
"""
STATUSES = ("SAFE", "DANGER", "SUSPICIOUS", "UNKNOWN")


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class Database:
    def __init__(self, path):
        self.path = str(path)

    @contextmanager
    def conn(self):
        c = sqlite3.connect(self.path, timeout=15)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        try:
            yield c
            c.commit()
        except Exception:
            c.rollback()
            raise
        finally:
            c.close()

    def init(self):
        with self.conn() as c:
            c.execute("PRAGMA journal_mode=WAL")
            c.executescript(SCHEMA)

    # ---------------------------------------------------------------- writes
    def log(self, event_type, message, scan_id=None, ts=None):
        with self.conn() as c:
            c.execute("INSERT INTO activity_log(ts,event_type,message,scan_id) VALUES (?,?,?,?)", (ts or _now(), event_type, message, scan_id))

    def save_scan(self, r: dict):
        with self.conn() as c:
            cur = c.execute(
                """INSERT INTO scans(scan_id,url,normalized_url,domain,registered_domain,ip_address,status,risk_score,confidence,
                   rule_score,ml_probability,coverage,summary,initiated_at,analysis_started_at,completed_at,duration_ms,is_sample)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (r["scan_id"], r["url"], r["normalized_url"], r["domain"], r["registered_domain"], r["ip_address"], r["status"],
                 r["risk_score"], r["confidence"], r["rule_score"], r["ml_probability"], r["coverage"], r["summary"],
                 r["initiated_at"], r["analysis_started_at"], r["completed_at"], r["duration_ms"], int(r.get("is_sample", False))))
            pk = cur.lastrowid
            c.executemany("INSERT INTO scan_findings(scan_pk,indicator_id,tag,category,title,detail,severity,points,evidence) VALUES (?,?,?,?,?,?,?,?,?)",
                          [(pk, i["id"], i["tag"], i["category"], i["title"], i["detail"], i["severity"], i["points"], i["evidence"]) for i in r["indicators"]])
            c.executemany("INSERT INTO scan_checks(scan_pk,check_key,label,status,detail,started_at,completed_at,duration_ms) VALUES (?,?,?,?,?,?,?,?)",
                          [(pk, k["key"], k["label"], k["status"], k["detail"], k["started_at"], k["completed_at"], k["duration_ms"]) for k in r["checks"]])
            extra = {"details": r["details"], "timeline": r["timeline"], "positives": r["positives"], "unavailable": r["unavailable"],
                     "techniques": r["techniques"], "recommendations": r["recommendations"]}
            c.execute("INSERT INTO scan_details(scan_pk,json) VALUES (?,?)", (pk, json.dumps(extra, default=str)))
            label = {"DANGER": "Dangerous URL detected", "SUSPICIOUS": "Suspicious URL flagged", "SAFE": "URL verified safe", "UNKNOWN": "Scan inconclusive"}[r["status"]]
            c.execute("INSERT INTO activity_log(ts,event_type,message,scan_id) VALUES (?,?,?,?)",
                      (r["completed_at"], "scan_" + r["status"].lower(), f"{label}: {r['domain']} (risk {r['risk_score']}/100)", r["scan_id"]))
        return pk

    def delete_scan(self, scan_id):
        with self.conn() as c:
            row = c.execute("SELECT id, domain FROM scans WHERE scan_id=?", (scan_id,)).fetchone()
            if not row:
                return None
            files = [x["file_name"] for x in c.execute("SELECT file_name FROM reports WHERE scan_pk=?", (row["id"],))]
            c.execute("DELETE FROM scans WHERE id=?", (row["id"],))
            c.execute("INSERT INTO activity_log(ts,event_type,message,scan_id) VALUES (?,?,?,?)", (_now(), "scan_deleted", f"Scan record deleted: {row['domain']}", None))
            return files

    def record_report(self, scan_id, file_name, size):
        with self.conn() as c:
            row = c.execute("SELECT id FROM scans WHERE scan_id=?", (scan_id,)).fetchone()
            if not row:
                return
            c.execute("INSERT OR REPLACE INTO reports(scan_pk,report_id,generated_at,file_name,file_size) VALUES (?,?,?,?,?)",
                      (row["id"], "RPT-" + scan_id, _now(), file_name, size))
            c.execute("INSERT INTO activity_log(ts,event_type,message,scan_id) VALUES (?,?,?,?)", (_now(), "report", f"PDF audit report generated for {scan_id}", scan_id))

    # ---------------------------------------------------------------- reads
    def get_scan(self, scan_id):
        with self.conn() as c:
            s = c.execute("SELECT * FROM scans WHERE scan_id=?", (scan_id,)).fetchone()
            if not s:
                return None
            r = dict(s)
            r["is_sample"] = bool(r["is_sample"])
            r["status"] = s["status"]
            r["indicators"] = [{"id": f["indicator_id"], "tag": f["tag"], "category": f["category"], "title": f["title"], "detail": f["detail"],
                                "severity": f["severity"], "points": f["points"], "evidence": f["evidence"]}
                               for f in c.execute("SELECT * FROM scan_findings WHERE scan_pk=? ORDER BY points DESC, id", (s["id"],))]
            r["checks"] = [{"key": k["check_key"], "label": k["label"], "status": k["status"], "detail": k["detail"], "started_at": k["started_at"],
                            "completed_at": k["completed_at"], "duration_ms": k["duration_ms"]}
                           for k in c.execute("SELECT * FROM scan_checks WHERE scan_pk=? ORDER BY id", (s["id"],))]
            d = c.execute("SELECT json FROM scan_details WHERE scan_pk=?", (s["id"],)).fetchone()
            r.update(json.loads(d["json"]) if d else {})
            rep = c.execute("SELECT * FROM reports WHERE scan_pk=?", (s["id"],)).fetchone()
            r["report"] = dict(rep) if rep else None
            return r

    @staticmethod
    def _where(q, status, sample=None):
        w, a = [], []
        if q:
            like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            w.append("(url LIKE ? ESCAPE '\\' OR domain LIKE ? ESCAPE '\\' OR scan_id LIKE ? ESCAPE '\\' OR ip_address LIKE ? ESCAPE '\\')")
            a += [like] * 4
        if status in STATUSES:
            w.append("status=?")
            a.append(status)
        return (" WHERE " + " AND ".join(w)) if w else "", a

    def list_scans(self, q="", status="", page=1, per_page=15):
        where, a = self._where(q, status)
        with self.conn() as c:
            total = c.execute(f"SELECT COUNT(*) n FROM scans{where}", a).fetchone()["n"]
            rows = c.execute(f"SELECT * FROM scans{where} ORDER BY completed_at DESC LIMIT ? OFFSET ?", a + [per_page, (page - 1) * per_page]).fetchall()
        return [dict(r) for r in rows], total

    def export_rows(self, q="", status=""):
        where, a = self._where(q, status)
        with self.conn() as c:
            return [dict(r) for r in c.execute(f"SELECT scan_id,url,domain,ip_address,status,risk_score,confidence,completed_at,duration_ms,is_sample FROM scans{where} ORDER BY completed_at DESC", a)]

    def stats(self):
        with self.conn() as c:
            counts = {r["status"]: r["n"] for r in c.execute("SELECT status, COUNT(*) n FROM scans GROUP BY status")}
            agg = c.execute("SELECT COUNT(*) total, AVG(risk_score) avg_risk, AVG(duration_ms) avg_ms FROM scans").fetchone()
            day = c.execute("SELECT COUNT(*) n FROM scans WHERE completed_at >= ?", ((datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(),)).fetchone()["n"]
            top = [dict(r) for r in c.execute("""SELECT title, COUNT(*) n, MAX(severity) sev FROM scan_findings WHERE points>0
                                                 GROUP BY title ORDER BY n DESC, title LIMIT 6""")]
            daily = {}
            for r in c.execute("SELECT substr(completed_at,1,10) d, status, COUNT(*) n FROM scans WHERE completed_at >= ? GROUP BY d, status",
                               ((datetime.now(timezone.utc) - timedelta(days=14)).isoformat(),)):
                daily.setdefault(r["d"], {})[r["status"]] = r["n"]
        days = []
        for i in range(13, -1, -1):
            d = (datetime.now(timezone.utc) - timedelta(days=i)).strftime("%Y-%m-%d")
            e = daily.get(d, {})
            days.append({"date": d, **{s.lower(): e.get(s, 0) for s in STATUSES}})
        return {"total": agg["total"] or 0, "safe": counts.get("SAFE", 0), "danger": counts.get("DANGER", 0),
                "suspicious": counts.get("SUSPICIOUS", 0), "unknown": counts.get("UNKNOWN", 0),
                "threats": counts.get("DANGER", 0) + counts.get("SUSPICIOUS", 0), "avg_risk": round(agg["avg_risk"] or 0, 1),
                "avg_seconds": round((agg["avg_ms"] or 0) / 1000, 1), "last_24h": day, "top_indicators": top, "daily": days}

    def activity(self, limit=10):
        with self.conn() as c:
            return [dict(r) for r in c.execute("SELECT * FROM activity_log ORDER BY ts DESC, id DESC LIMIT ?", (limit,))]

    def scan_id_exists(self, scan_id):
        with self.conn() as c:
            return c.execute("SELECT 1 FROM scans WHERE scan_id=?", (scan_id,)).fetchone() is not None
