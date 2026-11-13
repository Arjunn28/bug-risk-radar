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


# ---------------------------------------------------------------------------
# Phase 4 core models. Each run_* takes (fd, base, variants) where fd is one cached fold
# (everything already fit on the training years only) and returns a list of validation score
# arrays on the log-odds scale, one per variant. Seed 42 everywhere.
# ---------------------------------------------------------------------------
import copy

import scipy.sparse as sp
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import average_precision_score
from sklearn.naive_bayes import MultinomialNB
from sklearn.preprocessing import StandardScaler

from src.evaluate import logit

SEED = 42


def make_lasso(C):
    return LogisticRegression(l1_ratio=1.0, solver="liblinear", C=C, class_weight="balanced",
                              tol=1e-3, max_iter=200, random_state=SEED)


def make_ridge(C):
    return LogisticRegression(l1_ratio=0.0, solver="lbfgs", C=C, class_weight="balanced",
                              tol=1e-4, max_iter=1000, random_state=SEED)   # decision 40


def make_xgb(max_depth, learning_rate, n_estimators, y):
    from xgboost import XGBClassifier                    # lazy: never loaded in the MLP process
    return XGBClassifier(tree_method="hist", max_depth=max_depth, learning_rate=learning_rate,
                         n_estimators=n_estimators, scale_pos_weight=float((y == 0).sum() / (y == 1).sum()),
                         subsample=0.8, colsample_bytree=0.5, random_state=SEED, n_jobs=10)


def run_lasso(fd, base, variants):
    """L1 logistic on structured features plus masked TF-IDF."""
    X = sp.hstack([fd["S_tr"], fd["T_tr"]], format="csr")
    Xv = sp.hstack([fd["S_va"], fd["T_va"]], format="csr")
    m = make_lasso(base["C"]).fit(X, fd["y_tr"])
    return [m.decision_function(Xv)]


def run_ridge(fd, base, variants):
    """L2 logistic on structured features plus masked TF-IDF."""
    X = sp.hstack([fd["S_tr"], fd["T_tr"]], format="csr")
    Xv = sp.hstack([fd["S_va"], fd["T_va"]], format="csr")
    m = make_ridge(base["C"]).fit(X, fd["y_tr"])
    return [m.decision_function(Xv)]


def run_nb(fd, base, variants):
    """Multinomial Naive Bayes on masked word counts (text only). Score is the log odds."""
    m = MultinomialNB(alpha=base["alpha"]).fit(fd["C_tr"], fd["y_tr"])
    lp = m.predict_log_proba(fd["C_va"])
    return [lp[:, 1] - lp[:, 0]]


def run_rf(fd, base, variants):
    """Random forest on structured features plus 50 PCA components of the embeddings."""
    X = np.hstack([fd["S_tr"].toarray(), fd["P_tr"]]).astype(np.float32)
    Xv = np.hstack([fd["S_va"].toarray(), fd["P_va"]]).astype(np.float32)
    m = RandomForestClassifier(n_estimators=200, min_samples_leaf=base["min_samples_leaf"], max_features="sqrt",
                               class_weight="balanced_subsample", n_jobs=-1, random_state=SEED).fit(X, fd["y_tr"])
    return [logit(m.predict_proba(Xv)[:, 1])]


def run_xgb(fd, base, variants):
    """XGBoost on structured features plus the 5,000 most frequent TF-IDF terms (training-fold document frequency)."""
    top = fd["top5000"]
    X = sp.hstack([fd["S_tr"], fd["T_tr"][:, top]], format="csr").astype(np.float32)
    Xv = sp.hstack([fd["S_va"], fd["T_va"][:, top]], format="csr").astype(np.float32)
    y = fd["y_tr"]
    n_max = max(v["n_estimators"] for v in variants)
    m = make_xgb(base["max_depth"], base["learning_rate"], n_max, y).fit(X, y)
    return [m.predict(Xv, output_margin=True, iteration_range=(0, v["n_estimators"])) for v in variants]


def run_mlp(fd, base, variants):
    """MLP (PyTorch, MPS) on sentence embeddings plus structured features.

    Early stopping uses the last training year as an inner holdout (never the validation year).
    Class-weighted loss. The model at the best holdout epoch is used.
    """
    import torch
    import torch.nn as nn
    from src.cv import get_embeddings, load_static
    torch.set_num_threads(1)                       # CPU ops single-threaded; training stays on MPS (decision 42)
    torch.manual_seed(SEED)
    np.random.seed(SEED)
    dev = "mps" if torch.backends.mps.is_available() else "cpu"
    tr, va = fd["tr_idx"], fd["va_idx"]
    E = get_embeddings()
    sc = StandardScaler().fit(E[tr])                                   # scaler fit on training years only
    Xtr = np.hstack([sc.transform(E[tr]), fd["S_tr"].toarray()]).astype(np.float32)
    Xva = np.hstack([sc.transform(E[va]), fd["S_va"].toarray()]).astype(np.float32)
    ytr = fd["y_tr"].astype(np.float32)
    years = load_static()["pub_year"].to_numpy()[tr]
    hold = years == years.max()
    inner = ~hold
    pos_w = float((ytr[inner] == 0).sum() / (ytr[inner] == 1).sum())
    h, p = base["hidden"], base["dropout"]
    net = nn.Sequential(nn.Linear(Xtr.shape[1], h), nn.ReLU(), nn.Dropout(p), nn.Linear(h, h // 4), nn.ReLU(),
                        nn.Dropout(p), nn.Linear(h // 4, 1)).to(dev)
    loss_fn = nn.BCEWithLogitsLoss(pos_weight=torch.tensor(pos_w, device=dev))
    opt = torch.optim.AdamW(net.parameters(), lr=base.get("lr", 1e-3), weight_decay=1e-4)
    Xt, yt = torch.from_numpy(Xtr[inner]).to(dev), torch.from_numpy(ytr[inner]).to(dev)
    Xh, yh = torch.from_numpy(Xtr[hold]).to(dev), ytr[hold]
    g = torch.Generator().manual_seed(SEED)
    best, bad, state, best_ep = -1.0, 0, None, 0
    min_epochs = base.get("min_epochs", 0)           # early stopping cannot trigger before this epoch
    for epoch in range(base.get("epochs", 40)):    # "epochs" is only set by the smoke test
        net.train()
        perm = torch.randperm(len(Xt), generator=g)
        for i in range(0, len(perm), 1024):
            idx = perm[i:i + 1024].to(dev)
            opt.zero_grad()
            loss_fn(net(Xt[idx]).squeeze(1), yt[idx]).backward()
            opt.step()
        net.eval()
        with torch.no_grad():
            ap = average_precision_score(yh, net(Xh).squeeze(1).cpu().numpy())
        if ap > best:
            best, bad, state, best_ep = ap, 0, copy.deepcopy(net.state_dict()), epoch + 1
        else:
            bad += 1
            if epoch + 1 >= min_epochs and bad >= 5:
                break
    run_mlp.last = {"epochs_trained": epoch + 1, "best_epoch": best_ep, "best_holdout_pr_auc": float(best)}
    net.load_state_dict(state)
    net.eval()
    with torch.no_grad():
        return [net(torch.from_numpy(Xva).to(dev)).squeeze(1).cpu().numpy()]


def _grid(key, values, **fixed):
    return [({key: v, **fixed}, [{}]) for v in values]


# small grids; hyperparameters are chosen on CV3 to CV5 by mean PR-AUC
CORE = {
    "lasso": dict(run=run_lasso, jobs=3, groups=_grid("C", [0.01, 0.03, 0.1, 0.3, 1.0, 3.0]),
                  extend={"key": "C", "if_best": 3.0, "add": [10.0]}),   # C=10 only if C=3 wins
    "ridge": dict(run=run_ridge, jobs=3, groups=_grid("C", [0.003, 0.01, 0.03, 0.1, 0.3, 1.0, 3.0, 10.0]),
                  extend={"key": "C", "if_best": 10.0, "add": [30.0, 100.0]}),
    "naive_bayes": dict(run=run_nb, jobs=3, groups=_grid("alpha", [0.01, 0.03, 0.1, 0.3, 1.0])),
    "random_forest": dict(run=run_rf, jobs=1, groups=_grid("min_samples_leaf", [3, 10, 30])),
    "xgboost": dict(run=run_xgb, jobs=1, groups=[
        ({"max_depth": d, "learning_rate": lr}, [{"n_estimators": 200}, {"n_estimators": 400}])
        for d in (4, 6) for lr in (0.05, 0.1)]),
    "mlp": dict(run=run_mlp, jobs=1, groups=[({"hidden": h, "dropout": p}, [{}]) for h in (128, 256) for p in (0.2, 0.5)]),
}


# decision 41: one edge extension on CV3 to CV5; adopted only if it beats the current choice by >= 0.003 mean PR-AUC
EDGE_EXTENSIONS = {
    "random_forest": [({"min_samples_leaf": 1}, [{}])],
    "xgboost": [({"max_depth": 8, "learning_rate": 0.05}, [{"n_estimators": 400}, {"n_estimators": 800}]),
                ({"max_depth": 6, "learning_rate": 0.05}, [{"n_estimators": 800}])],
    # decision 43: revised MLP early stopping (patience 5, no stop before epoch 10) and a learning-rate grid
    "mlp": [({"hidden": h, "dropout": p, "lr": lr, "min_epochs": 10}, [{}]) for h in (128, 256) for p in (0.2, 0.5) for lr in (1e-3, 3e-4)],
}
