"""Expanding-window time CV (section 6). Never random k-fold.

Groups never span years (a group is one publish day), so year splits keep groups apart on their own.
"""
from functools import lru_cache
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import scipy.sparse as sp
from sklearn.decomposition import PCA
from sklearn.feature_extraction.text import CountVectorizer

from src.embed import load_embeddings
from src.evaluate import fold_metrics
from src.features import STRUCT_COLS, FoldFeaturizer, add_static_features

ROOT = Path(__file__).resolve().parents[1]
STATIC_PATH = ROOT / "data" / "interim" / "static_features_le2024.parquet"
CACHE_DIR = ROOT / "data" / "interim" / "fold_cache"
TUNE_FOLDS = ["CV3", "CV4", "CV5"]  # hyperparameters are tuned on these, then reported on all five
SEED = 42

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


# ---------------------------------------------------------------------------
# Phase 4 fold cache. Only rows published 2024 or earlier are ever loaded (2025 to 2026 stays untouched).
# ---------------------------------------------------------------------------
def prepare_static():
    """Build engineered features for 2010 to 2024 rows only and save them."""
    raw = pd.read_parquet(ROOT / "data" / "processed" / "cves.parquet")
    raw = raw[raw["pub_year"] <= 2024].reset_index(drop=True)      # filter BEFORE any feature is built
    d = add_static_features(raw, mask=True)
    keep = list(dict.fromkeys(["cve_id", "y", "pub_year", "pub_month", "group_id", "text_main", "cvss_base_score"] + STRUCT_COLS))
    STATIC_PATH.parent.mkdir(parents=True, exist_ok=True)
    d[keep].to_parquet(STATIC_PATH, index=False)
    return d[keep]


@lru_cache(maxsize=1)
def load_static():
    df = pd.read_parquet(STATIC_PATH)
    assert df["pub_year"].max() <= 2024, "2025 to 2026 rows must never be loaded in Phase 4"
    return df


@lru_cache(maxsize=1)
def get_embeddings():
    return load_embeddings(load_static())


def build_fold_cache(name):
    """Fit everything for one fold on its training years only, then save the matrices."""
    df = load_static()
    tr, va = {n: (a, b) for n, a, b in expanding_folds(df)}[name]
    train, val = df.iloc[tr], df.iloc[va]
    assert train["pub_year"].max() < val["pub_year"].min()
    fe = FoldFeaturizer(use_text=True).fit(train)
    T_tr, T_va = fe.transform_text(train), fe.transform_text(val)
    cvz = CountVectorizer(min_df=5, dtype=np.int32).fit(train["text_main"])
    E = get_embeddings()
    pca = PCA(50, random_state=SEED).fit(E[tr])
    doc_freq = np.asarray((T_tr > 0).sum(axis=0)).ravel()
    fd = dict(
        name=name, tr_idx=tr, va_idx=va, y_tr=train["y"].to_numpy(), y_va=val["y"].to_numpy(),
        S_tr=fe.transform_struct(train), S_va=fe.transform_struct(val), T_tr=T_tr, T_va=T_va,
        C_tr=cvz.transform(train["text_main"]), C_va=cvz.transform(val["text_main"]),
        P_tr=pca.transform(E[tr]).astype(np.float32), P_va=pca.transform(E[va]).astype(np.float32),
        top5000=np.argsort(-doc_freq, kind="stable")[:5000],
        struct_names=fe.struct_.get_feature_names_out(), tfidf_terms=fe.tfidf_.get_feature_names_out(),
        count_terms=cvz.get_feature_names_out(),
        fit_years=fe.fit_years_,
    )
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(fd, CACHE_DIR / f"{name}.joblib", compress=0)
    return name


@lru_cache(maxsize=2)
def load_fold(name):
    return joblib.load(CACHE_DIR / f"{name}.joblib")
