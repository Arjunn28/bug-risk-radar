"""Metrics. Primary: PR-AUC. Bootstrap and BH tests are added in Phase 5."""
import numpy as np
from sklearn.metrics import average_precision_score, brier_score_loss, roc_auc_score


def topk_per_month(df, score, k=100, seed=42):
    """Pick the k highest scores in each calendar month, pool the picks.

    Returns (precision, recall). Ties are broken at random (seeded).
    """
    score = np.asarray(score, dtype=float)
    tie = np.random.default_rng(seed).random(len(df))
    ym = (df["pub_year"].to_numpy() * 100 + df["pub_month"].to_numpy()).astype(int)
    y = df["y"].to_numpy()
    picked = tp = 0
    for m in np.unique(ym):
        idx = np.flatnonzero(ym == m)
        order = np.lexsort((tie[idx], -score[idx]))  # last key is primary: highest score first
        top = idx[order[:k]]
        picked += len(top)
        tp += int(y[top].sum())
    return tp / picked, tp / max(int(y.sum()), 1)


def fold_metrics(val, score, k=100, brier=True):
    y = val["y"].to_numpy()
    if y.sum() == 0 or y.sum() == len(y):  # metric undefined without both classes
        return {"n_val": len(val), "n_pos": int(y.sum()), "pr_auc": np.nan, "roc_auc": np.nan,
                "prec_top100pm": np.nan, "rec_top100pm": np.nan, "brier": np.nan}
    p, r = topk_per_month(val, score, k)
    return {
        "n_val": len(val), "n_pos": int(y.sum()),
        "pr_auc": average_precision_score(y, score),
        "roc_auc": roc_auc_score(y, score),
        "prec_top100pm": p, "rec_top100pm": r,
        "brier": brier_score_loss(y, np.clip(score, 0, 1)) if brier else np.nan,
    }
