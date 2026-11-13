"""Phase 4 wrap-up: calibration check for the finalists and the frozen config for Phase 5.

  python -m src.finalize --finalists lasso xgboost mlp

Calibration is fit on training data only. For validation year V the calibrator uses the out-of-fold scores
of the earlier folds (each made by a model that never saw those years), so no validation row is used.
"""
import argparse
import json
import subprocess
from datetime import date
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, brier_score_loss

from src.cv import expanding_folds, load_static
from src.evaluate import fit_isotonic, fit_platt, sigmoid
from src.features import STRUCT_COLS
from src.run_core import ALL_FOLDS, OUT

ROOT = Path(__file__).resolve().parents[1]


def oof(model, config):
    """{fold: (scores, y)} for the chosen setting."""
    df = load_static()
    out = {}
    for name, tr, va in expanding_folds(df):
        out[name] = (np.load(OUT / model / f"{config}__{name}.npy").astype(float), df["y"].to_numpy()[va])
    return out


def calibration_report(model, config):
    folds = oof(model, config)
    rows = []
    for i, f in enumerate(ALL_FOLDS):
        if i < 2:                       # CV1 and CV2 have no earlier folds to calibrate from
            continue
        cs = np.concatenate([folds[g][0] for g in ALL_FOLDS[:i]])
        cy = np.concatenate([folds[g][1] for g in ALL_FOLDS[:i]])
        s, y = folds[f]
        platt, iso = fit_platt(cs, cy), fit_isotonic(cs, cy)
        rows.append({"model": model, "fold": f, "n_cal": len(cy), "pos_cal": int(cy.sum()),
                     "brier_raw": brier_score_loss(y, sigmoid(s)),
                     "brier_platt": brier_score_loss(y, platt(s)),
                     "brier_isotonic": brier_score_loss(y, iso(s)),
                     "brier_prevalence_only": brier_score_loss(y, np.full(len(y), cy.mean())),
                     "pr_auc_raw": average_precision_score(y, s),
                     "pr_auc_isotonic": average_precision_score(y, iso(s))})
    return pd.DataFrame(rows)


def main(finalists):
    best = {m: json.loads((OUT / m / "_best.json").read_text()) for m in finalists}
    cal = pd.concat([calibration_report(m, best[m]["best_config"]) for m in finalists], ignore_index=True)
    cal.to_csv(ROOT / "reports" / "tables" / "calibration_finalists_per_fold.csv", index=False)
    mean = cal.groupby("model", sort=False)[[c for c in cal.columns if c.startswith("brier") or c.startswith("pr_auc")]].mean()
    mean["chosen_calibration"] = np.where(mean["brier_platt"] <= mean["brier_isotonic"], "platt", "isotonic")
    mean.to_csv(ROOT / "reports" / "tables" / "calibration_finalists_mean.csv")

    per_fold = pd.read_csv(ROOT / "reports" / "tables" / "core_cv_results_per_fold.csv")
    try:
        head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    except Exception:
        head = None
    cfg = {
        "frozen_on": date.today().isoformat(),
        "code_head_when_frozen": head,
        "data": {"train_years": "2010 to 2024", "test_years": "2025 to 2026", "test_set_touched": False,
                 "cutoff_date": "2026-11-12", "h3_cohort": "published 2022-01-01 onward"},
        "seed": 42,
        "features": {
            "mask_hindsight": True,
            "structured_columns": STRUCT_COLS,
            "tfidf": {"ngram_range": [1, 2], "min_df": 5, "sublinear_tf": True},
            "xgboost_tfidf_top_terms": 5000, "embedding_model": "sentence-transformers/all-MiniLM-L6-v2",
            "pca_components_for_rf": 50, "fit_scope": "inside each training fold or the full 2010 to 2024 training set",
            "vendor_aliases": "src/features.py VENDOR_ALIASES",
        },
        "finalists": [{
            "model": m, "params": best[m]["best_params"], "config_id": best[m]["best_config"],
            "tune_mean_pr_auc_cv3_5": best[m]["tune_mean_pr_auc"],
            "cv_mean_pr_auc_all5": float(per_fold[per_fold.model == m].pr_auc.mean()),
            "calibration": mean.loc[m, "chosen_calibration"],
        } for m in finalists],
        "fixed_settings": {
            "lasso": {"input": "structured features + masked TF-IDF", "solver": "liblinear", "l1_ratio": 1.0, "class_weight": "balanced",
                      "tol": 1e-3, "max_iter": 200},
            "ridge": {"input": "structured features + masked TF-IDF", "solver": "lbfgs", "l1_ratio": 0.0, "class_weight": "balanced",
                      "tol": 1e-4, "max_iter": 1000},
            "xgboost": {"input": "structured features + top 5,000 TF-IDF terms by training document frequency", "tree_method": "hist",
                        "subsample": 0.8, "colsample_bytree": 0.5, "scale_pos_weight": "negatives / positives of the training set",
                        "n_jobs": 10},
        },
        "text_rule": {"hindsight_flag": "src/features.py HIND_RE (7 strict patterns plus past tense, word boundaries)",
                      "masking": "drop every flagged sentence; if a description would become empty, drop only the hindsight clause (decision 39)",
                      "desc_len": "length of the masked text", "embeddings": "re-encoded from masked text (sensitivity run only uses raw)"},
        "vendor_history": {"window_days": 365, "features": ["vendor_cve_365d", "vendor_kev_365d"], "transform": "log1p",
                           "kev_launch": "2021-11-03 (count is zero before this date)"},
        "excluded_from_features": ["year columns", "declared_exploited", "references", "NIST fields", "adp", "EPSS"],
        "calibration_plan": ("Fit the chosen calibrator on the pooled out-of-fold scores of CV1 to CV5 (validation years 2020 to 2024, "
                             "each scored by a model trained only on earlier years). Apply it to the scores of the final model "
                             "trained on 2010 to 2024. No 2025 to 2026 row is used."),
        "phase5_rule": "Score 2025 to 2026 exactly once with these settings. No retuning after the test set is seen.",
    }
    (ROOT / "config").mkdir(exist_ok=True)
    (ROOT / "config" / "final_config.json").write_text(json.dumps(cfg, indent=2))
    print(mean.round(5).to_string())
    print(json.dumps([{k: f[k] for k in ("model", "params", "calibration")} for f in cfg["finalists"]], indent=1))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--finalists", nargs="+", required=True)
    main(ap.parse_args().finalists)
