"""Model training + evaluation (precision / recall / F1 / confusion matrix). Optimises for PHISHING RECALL."""
from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split

from .features import FEATURE_NAMES, vectorize

TARGET_RECALL = 0.95
MODEL_FILE, METRICS_FILE = "phish_model.joblib", "metrics.json"


def _rf():
    return RandomForestClassifier(n_estimators=300, min_samples_leaf=2, class_weight="balanced", n_jobs=-1, random_state=42)


def _metrics(y, proba, thr):
    pred = (proba >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {"threshold": round(float(thr), 4), "precision": round(precision_score(y, pred, zero_division=0), 4),
            "recall": round(recall_score(y, pred), 4), "f1": round(f1_score(y, pred), 4),
            "accuracy": round(accuracy_score(y, pred), 4), "roc_auc": round(roc_auc_score(y, proba), 4),
            "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
            "false_negative_rate": round(fn / max(1, fn + tp), 4)}


def train(rows: list, model_dir: Path, source: str, synthetic: bool) -> dict:
    X = np.array([vectorize(u) for u, _ in rows])
    y = np.array([l for _, l in rows])
    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
    # choose the decision threshold on a validation split: highest threshold that keeps recall >= target
    X_fit, X_val, y_fit, y_val = train_test_split(X_tr, y_tr, test_size=0.2, stratify=y_tr, random_state=1)
    vm = _rf().fit(X_fit, y_fit)
    vp = vm.predict_proba(X_val)[:, 1]
    thr = 0.5
    for t in np.arange(0.9, 0.05, -0.01):
        if recall_score(y_val, (vp >= t).astype(int)) >= TARGET_RECALL:
            thr = float(t)
            break
    thr = min(thr, 0.5)
    model = _rf().fit(X_tr, y_tr)
    proba = model.predict_proba(X_te)[:, 1]
    cv = cross_val_score(_rf(), X, y, cv=StratifiedKFold(5, shuffle=True, random_state=0), scoring="f1")
    imp = sorted(zip(FEATURE_NAMES, model.feature_importances_), key=lambda t: -t[1])
    metrics = {
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "sklearn_version": sklearn.__version__,
        "algorithm": "RandomForestClassifier (300 trees, class_weight=balanced)", "data_source": source, "synthetic_data": synthetic,
        "n_total": int(len(y)), "n_train": int(len(y_tr)), "n_test": int(len(y_te)), "n_phishing": int(y.sum()), "n_legitimate": int((y == 0).sum()),
        "target_recall": TARGET_RECALL, "threshold": round(thr, 4), "test_at_default_0.5": _metrics(y_te, proba, 0.5),
        "test_at_selected_threshold": _metrics(y_te, proba, thr),
        "cv_f1_mean": round(float(cv.mean()), 4), "cv_f1_std": round(float(cv.std()), 4),
        "feature_importance": [{"feature": f, "importance": round(float(i), 4)} for f, i in imp[:15]],
        "warning": ("Trained on a SYNTHETIC bootstrap corpus because no internet access was available when this model was built. "
                    "These scores measure pattern learning on generated URLs, not real-world phishing performance. "
                    "Retrain with real data (python train_model.py --phishtank ... --tranco ...)." if synthetic else None),
    }
    model_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": model, "features": FEATURE_NAMES, "threshold": thr, "sklearn_version": sklearn.__version__,
                 "source": source, "synthetic": synthetic}, model_dir / MODEL_FILE)
    (model_dir / METRICS_FILE).write_text(json.dumps(metrics, indent=2))
    return metrics


def bootstrap_train(model_dir: Path, n_each: int = 8000) -> dict:
    from .bootstrap_data import generate
    return train(generate(n_each), model_dir, f"Synthetic bootstrap corpus ({2 * n_each} generated URLs)", True)


def load_labeled_csv(path: str) -> list:
    """CSV with columns url,label (label: 1/phishing/malicious or 0/legitimate/benign)."""
    rows = []
    with open(path, newline="", encoding="utf-8", errors="replace") as fh:
        for r in csv.DictReader(fh):
            lab = str(r.get("label", "")).strip().lower()
            rows.append((r["url"].strip(), 1 if lab in ("1", "phishing", "malicious", "bad", "phish") else 0))
    return rows


def load_phishtank(path: str, limit: int | None = None) -> list:
    """PhishTank `verified_online.csv` (has a `url` column)."""
    out = []
    with open(path, newline="", encoding="utf-8", errors="replace") as fh:
        for r in csv.DictReader(fh):
            out.append((r["url"].strip(), 1))
            if limit and len(out) >= limit:
                break
    return out


def load_tranco(path: str, limit: int = 50000) -> list:
    """Tranco list CSV: rank,domain -> https://domain/ as legitimate samples."""
    out = []
    with open(path, newline="", encoding="utf-8", errors="replace") as fh:
        for row in csv.reader(fh):
            if len(row) >= 2:
                out.append((f"https://{row[1].strip()}/", 0))
            if len(out) >= limit:
                break
    return out
