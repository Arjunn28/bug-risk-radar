"""Model definitions. Phase 3: the four baselines. Each takes (train, val, seed) and returns val scores.

Every fit happens on `train` only. Static columns come from features.add_static_features.
"""
import numpy as np
import pandas as pd
from sklearn.linear_model import LinearRegression, LogisticRegression

from src.features import FoldFeaturizer


def random_ranking(train, val, seed):
    return np.random.default_rng(seed).random(len(val))


def cvss_ranking(train, val, seed):
    """CNA base score; missing scores ranked last."""
    return pd.to_numeric(val["cvss_base_score"], errors="coerce").fillna(-1).to_numpy(float)


def logistic_structured(train, val, seed):
    """Logistic regression on structured day-one features (no text). Balanced class weights, C=1, not tuned."""
    fe = FoldFeaturizer(use_text=False)
    Xtr = fe.fit_transform(train)
    model = LogisticRegression(class_weight="balanced", C=1.0, max_iter=3000)
    model.fit(Xtr, train["y"])
    return model.predict_proba(fe.transform(val))[:, 1]


def _lpm_design(d):
    """CNA score, has-score flag, attack vector, privileges required and their interaction (main effects kept)."""
    base = pd.DataFrame({"cvss_score": d["cvss_score_f"], "has_cna_score": d["has_cna_score"]})
    av = pd.get_dummies(d["cvss_av_f"], prefix="av")
    pr = pd.get_dummies(d["cvss_pr_f"], prefix="pr")
    inter = pd.get_dummies(d["cvss_av_f"] + "_x_" + d["cvss_pr_f"], prefix="avxpr")
    return pd.concat([base, av, pr, inter], axis=1).astype(float)


def lpm_interaction(train, val, seed):
    """Linear probability model: ordinary least squares on y with attack vector x privileges required."""
    Xtr = _lpm_design(train)
    model = LinearRegression().fit(Xtr, train["y"])
    Xva = _lpm_design(val).reindex(columns=Xtr.columns, fill_value=0.0)
    return model.predict(Xva)


BASELINES = {
    "random (mean of 20 draws)": dict(fn=random_ranking, brier=False, repeats=20),
    "CVSS ranking (missing last)": dict(fn=cvss_ranking, brier=False),
    "logistic, structured features": dict(fn=logistic_structured, brier=True),
    "linear probability, AV x PR": dict(fn=lpm_interaction, brier=True),
}
