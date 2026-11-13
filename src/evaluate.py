"""Metrics. Primary: PR-AUC. Bootstrap and BH tests are added in Phase 5."""
import numpy as np
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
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


def fold_metrics(val, score, k=100, brier=True, prob=None):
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
        "brier": brier_score_loss(y, np.clip(score if prob is None else prob, 0, 1)) if brier else np.nan,
    }


def sigmoid(z):
    return 1.0 / (1.0 + np.exp(-np.clip(z, -30, 30)))


def logit(p, eps=1e-6):
    p = np.clip(p, eps, 1 - eps)
    return np.log(p / (1 - p))


def fit_platt(score, y):
    """Platt scaling: logistic regression on the score. Returns a function score -> probability."""
    m = LogisticRegression(C=1e6, max_iter=1000).fit(np.asarray(score).reshape(-1, 1), y)
    return lambda s: m.predict_proba(np.asarray(s).reshape(-1, 1))[:, 1]


def fit_isotonic(score, y):
    """Isotonic calibration. Returns a function score -> probability."""
    m = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0).fit(score, y)
    return m.predict


# ---------------------------------------------------------------------------
# Phase 5: stratified paired bootstrap (decision 46). A resample with replacement equals integer weights
# on the original rows, so each score is sorted once and PR-AUC comes from weighted cumulative sums.
# ---------------------------------------------------------------------------
class _SortedScore:
    def __init__(self, score, y):
        order = np.argsort(-np.asarray(score, dtype=float), kind="mergesort")
        s = np.asarray(score, dtype=float)[order]
        self.order, self.y = order, np.asarray(y)[order].astype(float)
        self.ends = np.r_[np.flatnonzero(np.diff(s) != 0), len(s) - 1]   # last row of each tied group

    def ap(self, w):
        w = w[self.order]
        tp = np.cumsum(w * self.y)[self.ends]
        fp = np.cumsum(w * (1 - self.y))[self.ends]
        recall = tp / tp[-1]
        precision = tp / np.maximum(tp + fp, 1e-12)
        return float(np.sum(np.diff(np.r_[0.0, recall]) * precision))


def weighted_ap(y, score, w=None):
    """Average precision with optional row weights; equals sklearn average_precision_score."""
    return _SortedScore(score, y).ap(np.ones(len(y)) if w is None else np.asarray(w, dtype=float))


def bootstrap_pr_auc(y, scores, n=1000, seed=42):
    """Stratified paired bootstrap: positives and negatives resampled separately, same draws for every score.

    scores: {name: array}. Returns {name: array of n PR-AUC values}.
    """
    y = np.asarray(y)
    pos, neg = np.flatnonzero(y == 1), np.flatnonzero(y == 0)
    rng = np.random.default_rng(seed)
    sorted_scores = {k: _SortedScore(v, y) for k, v in scores.items()}
    out = {k: np.empty(n) for k in scores}
    for b in range(n):
        w = np.bincount(rng.choice(pos, len(pos)), minlength=len(y)).astype(float)
        w += np.bincount(rng.choice(neg, len(neg)), minlength=len(y))
        for k, ss in sorted_scores.items():
            out[k][b] = ss.ap(w)
    return out


def ci(values, level=0.95):
    a = (1 - level) / 2
    return float(np.quantile(values, a)), float(np.quantile(values, 1 - a))


def bootstrap_topk(df, scores, k=100, n=1000, seed=42):
    """Stratified paired bootstrap of precision and recall at the top k per calendar month.

    Positives and negatives are resampled separately. Every method sees the same resamples and the same
    tie-breaking key. Resampled duplicates can occupy several slots of a month's top k.
    Returns {name: {"precision": array, "recall": array}}.
    """
    y = df["y"].to_numpy()
    ym = (df["pub_year"].to_numpy() * 100 + df["pub_month"].to_numpy()).astype(int)
    months = np.unique(ym)
    mid = np.searchsorted(months, ym)
    pos, neg = np.flatnonzero(y == 1), np.flatnonzero(y == 0)
    tie = np.random.default_rng(seed + 1).random(len(df))
    rng = np.random.default_rng(seed)
    out = {name: {"precision": np.empty(n), "recall": np.empty(n)} for name in scores}
    for b in range(n):
        idx = np.r_[rng.choice(pos, len(pos)), rng.choice(neg, len(neg))]
        m, yy = mid[idx], y[idx]
        for name, sc in scores.items():
            order = np.lexsort((tie[idx], -np.asarray(sc, dtype=float)[idx], m))
            ms = m[order]
            rank = np.arange(len(idx)) - np.searchsorted(ms, np.arange(len(months)))[ms]
            sel = order[rank < k]
            out[name]["precision"][b] = yy[sel].mean()
            out[name]["recall"][b] = yy[sel].sum() / yy.sum()
    return out
