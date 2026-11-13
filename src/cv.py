"""Expanding-window time CV (section 6). Never random k-fold.

Groups never span years (a group is one publish day), so year splits keep groups apart on their own.
"""
import numpy as np
import pandas as pd

from src.evaluate import fold_metrics

# (name, last training year, validation year); training always starts in 2010
FOLDS = [("CV1", 2019, 2020), ("CV2", 2020, 2021), ("CV3", 2021, 2022), ("CV4", 2022, 2023), ("CV5", 2023, 2024)]
FINAL = ("Final", 2024, (2025, 2026))  # locked test, touched once in Phase 5
METRICS = ["pr_auc", "roc_auc", "prec_top100pm", "rec_top100pm", "brier"]


def expanding_folds(df):
    """Yield (name, train_idx, val_idx) as positional index arrays."""
    year = df["pub_year"].to_numpy()
    for name, last_train, val_year in FOLDS:
        yield name, np.flatnonzero((year >= 2010) & (year <= last_train)), np.flatnonzero(year == val_year)


def run_cv(df, methods, k=100, subsets=("all", "cna_score_only")):
    """Score every method on every fold.

    methods: {name: dict(fn=fn(train, val, seed) -> scores, brier=bool, repeats=int)}.
    Returns a long DataFrame: method, subset, fold, n_val, n_pos and the metrics.
    """
    rows = []
    for fold, tr, va in expanding_folds(df):
        train, val = df.iloc[tr], df.iloc[va]
        for name, spec in methods.items():
            repeats = spec.get("repeats", 1)
            draws = [spec["fn"](train, val, 42 + i) for i in range(repeats)]
            for sub in subsets:
                mask = np.ones(len(val), bool) if sub == "all" else (val["has_cna_score"].to_numpy() == 1)
                res = [fold_metrics(val[mask], s[mask], k, spec.get("brier", True)) for s in draws]
                avg = {m: np.nanmean([r[m] for r in res]) if not all(np.isnan(r[m]) for r in res) else np.nan
                       for m in METRICS}
                rows.append({"method": name, "subset": sub, "fold": fold,
                             "n_val": res[0]["n_val"], "n_pos": res[0]["n_pos"], **avg})
    return pd.DataFrame(rows)


def summarize(res):
    """Mean over folds per method and subset."""
    g = res.groupby(["subset", "method"], sort=False)[METRICS + ["n_pos"]].mean()
    return g
