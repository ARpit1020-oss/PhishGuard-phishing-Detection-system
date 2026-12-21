"""Train / retrain the phishing model.

  python train_model.py                       # bootstrap (synthetic) corpus - works offline
  python train_model.py --dataset my.csv      # CSV with columns: url,label
  python train_model.py --phishtank verified_online.csv --tranco top-1m.csv --n-legit 50000
"""
import argparse
import json
import sys
from pathlib import Path

from phishguard.ml import train as T
from phishguard.settings import BASE_DIR

ap = argparse.ArgumentParser()
ap.add_argument("--dataset")
ap.add_argument("--phishtank")
ap.add_argument("--tranco")
ap.add_argument("--n-legit", type=int, default=50000)
ap.add_argument("--n-phish", type=int, default=50000)
a = ap.parse_args()
out = Path(BASE_DIR / "models")
if a.dataset:
    m = T.train(T.load_labeled_csv(a.dataset), out, f"Labelled CSV: {Path(a.dataset).name}", False)
elif a.phishtank and a.tranco:
    rows = T.load_phishtank(a.phishtank, a.n_phish) + T.load_tranco(a.tranco, a.n_legit)
    m = T.train(rows, out, f"PhishTank ({Path(a.phishtank).name}) + Tranco ({Path(a.tranco).name})", False)
elif a.phishtank or a.tranco:
    sys.exit("Provide BOTH --phishtank and --tranco (or --dataset).")
else:
    m = T.bootstrap_train(out)
t = m["test_at_selected_threshold"]
print(json.dumps({k: t[k] for k in ("threshold", "precision", "recall", "f1", "confusion_matrix")}, indent=2))
if m["warning"]:
    print("\nWARNING:", m["warning"])
