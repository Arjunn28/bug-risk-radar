"""Phase 5 final test. Touches 2025 to 2026 exactly once (decision 45).

  python -m src.final_test

Retrains ridge, lasso and XGBoost on 2010 to 2024 with config/final_config.json, applies Platt calibration
fit on the pooled out-of-fold scores of CV1 to CV5, scores 2025 to 2026 once and saves everything.
Refuses to run if the config says the test set was already touched or if src/ or config/ has uncommitted changes.
"""
import hashlib
import json
import subprocess
import time
from datetime import datetime
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import scipy.sparse as sp
from sklearn.linear_model import LogisticRegression

from src.features import FoldFeaturizer, add_static_features
from src.models import make_lasso, make_ridge, make_xgb

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "config" / "final_config.json"
SCORES = ROOT / "reports" / "test_scores" / "test_scores.csv.gz"
MODELS = ROOT / "data" / "interim" / "final_models.joblib"
KEEP = ["cve_id", "y", "pub_year", "pub_month", "date_published", "cvss_base_score", "has_cna_score",
        "updated_after_kev", "ref_count", "ref_has_exploit_tag", "days_to_kev", "kev_date_added", "declared_exploited"]


def load_full_static(mask=True):
    """Engineered features for every row (2010 to 2026). Vendor windows are time-causal, so this matches Phase 4."""
    raw = pd.read_parquet(ROOT / "data" / "processed" / "cves.parquet")
    return add_static_features(raw, mask=mask)


def platt_from_oof(model):
    """Platt calibrator fit on the pooled out-of-fold scores of CV1 to CV5 (validation years 2020 to 2024)."""
    from src.finalize import oof
    best = json.loads((ROOT / "data" / "interim" / "tuning" / model / "_best.json").read_text())
    folds = oof(model, best["best_config"])
    s = np.concatenate([folds[f][0] for f in folds]); y = np.concatenate([folds[f][1] for f in folds])
    return LogisticRegression(C=1e6, max_iter=1000).fit(s.reshape(-1, 1), y)


def fit_and_score(train, test, cfg, models=("ridge", "lasso", "xgboost")):
    """Fit the finalists on `train` only and return raw test scores plus the fitted objects."""
    params = {f["model"]: f["params"] for f in cfg["finalists"]}
    fe = FoldFeaturizer(use_text=True).fit(train)
    S_tr, S_te = fe.transform_struct(train), fe.transform_struct(test)
    T_tr, T_te = fe.transform_text(train), fe.transform_text(test)
    X_tr, X_te = sp.hstack([S_tr, T_tr], format="csr"), sp.hstack([S_te, T_te], format="csr")
    y = train["y"].to_numpy()
    out, fitted = {}, {"featurizer": fe}
    for name in models:
        t0 = time.time()
        if name in ("ridge", "lasso"):
            m = (make_ridge if name == "ridge" else make_lasso)(params[name]["C"]).fit(X_tr, y)
            out[name] = m.decision_function(X_te)
        else:
            top = np.argsort(-np.asarray((T_tr > 0).sum(axis=0)).ravel(), kind="stable")[:5000]
            Xx_tr = sp.hstack([S_tr, T_tr[:, top]], format="csr").astype(np.float32)
            Xx_te = sp.hstack([S_te, T_te[:, top]], format="csr").astype(np.float32)
            p = params["xgboost"]
            m = make_xgb(p["max_depth"], p["learning_rate"], p["n_estimators"], y).fit(Xx_tr, y)
            out[name] = m.predict(Xx_te, output_margin=True)
            fitted["xgb_top5000"] = top
        fitted[name] = m
        print(f"  {name} fit and scored in {time.time() - t0:.0f}s", flush=True)
    return out, fitted


def main():
    cfg = json.loads(CONFIG.read_text())
    if cfg["data"]["test_set_touched"]:
        raise SystemExit("config says the test set was already touched. Analysis must read the saved scores.")
    dirty = subprocess.check_output(["git", "status", "--porcelain", "src", "config"], cwd=ROOT, text=True).strip()
    if dirty:
        raise SystemExit(f"commit src/ and config/ first so the hash matches the scoring code:\n{dirty}")
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()

    t0 = time.time()
    d = load_full_static(mask=True)
    train, test = d[d["pub_year"] <= 2024], d[d["pub_year"] >= 2025]
    assert train["pub_year"].max() < test["pub_year"].min()
    print(f"train {len(train):,} rows ({int(train.y.sum())} positives) | test {len(test):,} rows ({int(test.y.sum())} positives)", flush=True)
    raw, fitted = fit_and_score(train, test, cfg)
    res = test[KEEP].copy()
    for name, s in raw.items():
        cal = platt_from_oof(name)
        fitted[f"platt_{name}"] = cal
        res[f"{name}_raw"] = s
        res[f"{name}_cal"] = cal.predict_proba(np.asarray(s).reshape(-1, 1))[:, 1]
    SCORES.parent.mkdir(parents=True, exist_ok=True)
    res.to_csv(SCORES, index=False, compression="gzip")
    joblib.dump(fitted, MODELS)
    sha = hashlib.sha256(SCORES.read_bytes()).hexdigest()
    cfg["data"]["test_set_touched"] = True
    cfg["test_scoring"] = {"scored_at": datetime.now().isoformat(timespec="seconds"), "scoring_code_commit": head,
                           "scores_file": str(SCORES.relative_to(ROOT)), "scores_sha256": sha,
                           "test_rows": int(len(res)), "test_positives": int(res.y.sum())}
    CONFIG.write_text(json.dumps(cfg, indent=2))
    print(f"scored once in {(time.time() - t0) / 60:.1f} min | commit {head[:7]} | sha256 {sha[:12]}", flush=True)


if __name__ == "__main__":
    main()
