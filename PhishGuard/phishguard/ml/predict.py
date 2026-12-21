from __future__ import annotations

import json
import logging
import threading
from pathlib import Path

import joblib
import sklearn

from .features import extract_features, vectorize, FEATURE_NAMES

log = logging.getLogger("phishguard.ml")


class PhishModel:
    def __init__(self, model_dir: Path):
        self.model_dir = Path(model_dir)
        self._bundle = None
        self._lock = threading.Lock()

    def _load(self):
        with self._lock:
            if self._bundle is not None:
                return self._bundle
            path = self.model_dir / "phish_model.joblib"
            bundle = None
            if path.exists():
                try:
                    bundle = joblib.load(path)
                    if bundle.get("sklearn_version") != sklearn.__version__ or bundle.get("features") != FEATURE_NAMES:
                        log.warning("Model was built with a different scikit-learn/feature set - retraining.")
                        bundle = None
                except Exception:  # noqa: BLE001
                    log.exception("Could not load model - retraining.")
            if bundle is None:
                from .train import bootstrap_train
                bootstrap_train(self.model_dir)
                bundle = joblib.load(path)
            self._bundle = bundle
            return bundle

    def info(self) -> dict:
        mf = self.model_dir / "metrics.json"
        return json.loads(mf.read_text()) if mf.exists() else {}

    def predict(self, url: str) -> dict:
        try:
            b = self._load()
            p = float(b["model"].predict_proba([vectorize(url)])[0][1])
            feats = extract_features(url)
            imp = sorted(zip(FEATURE_NAMES, b["model"].feature_importances_), key=lambda t: -t[1])[:8]
            return {"status": "ok", "probability": round(p, 4), "threshold": round(b["threshold"], 4),
                    "flagged": p >= b["threshold"], "synthetic_training_data": bool(b.get("synthetic")),
                    "training_source": b.get("source"),
                    "top_features": [{"feature": n, "value": round(float(feats[n]), 3), "importance": round(float(i), 4)} for n, i in imp],
                    "features": {k: (round(v, 4) if isinstance(v, float) else v) for k, v in feats.items()}}
        except Exception as exc:  # noqa: BLE001 - ML failure must degrade, never crash or default to SAFE
            log.exception("ML prediction failed")
            return {"status": "unavailable", "error": f"{type(exc).__name__}", "probability": None, "flagged": False, "features": {}}
