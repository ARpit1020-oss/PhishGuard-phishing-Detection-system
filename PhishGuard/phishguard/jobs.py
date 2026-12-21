"""Background scan jobs with live, real progress (each step is reported by the scanner as it actually runs)."""
from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from .scanner.engine import STEPS

log = logging.getLogger("phishguard.jobs")


class JobManager:
    def __init__(self, scanner, db, max_workers=4):
        self.scanner, self.db = scanner, db
        self.pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="scan")
        self.jobs, self.lock = {}, threading.Lock()

    def submit(self, raw_url: str) -> str:
        scan_id = self.scanner.new_scan_id()
        while self.db.scan_id_exists(scan_id):
            scan_id = self.scanner.new_scan_id()
        job = {"scan_id": scan_id, "state": "queued", "created": time.time(), "error": None,
               "steps": {k: {"label": l, "state": "pending"} for k, l in STEPS}}
        with self.lock:
            self._prune()
            self.jobs[scan_id] = job
        self.pool.submit(self._run, job, raw_url)
        return scan_id

    def _progress(self, job):
        def cb(step, state, msg=None):
            with self.lock:
                if step in job["steps"]:
                    job["steps"][step]["state"] = state
        return cb

    def _run(self, job, raw_url):
        job["state"] = "running"
        try:
            result = self.scanner.scan(raw_url, scan_id=job["scan_id"], progress=self._progress(job))
            self.db.save_scan(result)
            job["state"] = "completed"
        except Exception:  # noqa: BLE001
            log.exception("scan failed")
            job["state"], job["error"] = "failed", "The scan could not be completed due to an internal error."

    def forget(self, scan_id):
        with self.lock:
            self.jobs.pop(scan_id, None)

    def _prune(self):
        cutoff = time.time() - 900
        for k in [k for k, j in self.jobs.items() if j["created"] < cutoff and j["state"] in ("completed", "failed")]:
            del self.jobs[k]

    def status(self, scan_id):
        with self.lock:
            j = self.jobs.get(scan_id)
            if not j:
                return None
            steps = [{"key": k, **v} for k, v in j["steps"].items()]
        done = sum(1 for s in steps if s["state"] in ("done", "warn", "skipped"))
        return {"scan_id": scan_id, "state": j["state"], "steps": steps, "progress": int(done / len(steps) * 100) if j["state"] != "completed" else 100, "error": j["error"]}
