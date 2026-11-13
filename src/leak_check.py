"""Leak detector for text models (decision 34).

For each fold, list terms in the model's vocabulary that appear in at least 10 validation documents
with validation precision (share exploited) above 50%. Training-year precision is shown next to it,
because a term can only be exploited by a model if it was predictive in training too.
MLP and random forest use embeddings, so their check runs on the fold's TF-IDF vocabulary as a proxy.
"""
from pathlib import Path

import numpy as np
import pandas as pd

from src.cv import load_fold

ROOT = Path(__file__).resolve().parents[1]
ALL_FOLDS = ["CV1", "CV2", "CV3", "CV4", "CV5"]
VOCAB = {"lasso": "tfidf", "ridge": "tfidf", "naive_bayes": "counts", "xgboost": "tfidf_top5000",
         "mlp": "tfidf (proxy, model uses embeddings)", "random_forest": "tfidf (proxy, model uses PCA of embeddings)"}


def _doc_counts(M, y):
    B = (M > 0).tocsr()
    docs = np.asarray(B.sum(axis=0)).ravel()
    hits = np.asarray(B[np.flatnonzero(y == 1)].sum(axis=0)).ravel()
    return docs, hits


def check(model, min_docs=10, min_precision=0.5):
    vocab = VOCAB[model]
    out = []
    for fold in ALL_FOLDS:
        fd = load_fold(fold)
        if vocab == "counts":
            Mtr, Mva, terms = fd["C_tr"], fd["C_va"], fd["count_terms"]
        elif vocab == "tfidf_top5000":
            idx = fd["top5000"]
            Mtr, Mva, terms = fd["T_tr"][:, idx], fd["T_va"][:, idx], fd["tfidf_terms"][idx]
        else:
            Mtr, Mva, terms = fd["T_tr"], fd["T_va"], fd["tfidf_terms"]
        vd, vh = _doc_counts(Mva, fd["y_va"])
        td, th = _doc_counts(Mtr, fd["y_tr"])
        sel = (vd >= min_docs) & (vh / np.maximum(vd, 1) > min_precision)
        out.append(pd.DataFrame({"model": model, "vocabulary": vocab, "fold": fold, "term": terms[sel],
                                 "val_docs": vd[sel], "val_exploited": vh[sel],
                                 "val_precision": (vh[sel] / vd[sel]).round(3),
                                 "train_docs": td[sel], "train_exploited": th[sel],
                                 "train_precision": (th[sel] / np.maximum(td[sel], 1)).round(3)}))
    res = pd.concat(out, ignore_index=True).sort_values(["fold", "val_docs"], ascending=[True, False])
    res.to_csv(ROOT / "reports" / "tables" / f"leak_check_{model}.csv", index=False)
    return res


if __name__ == "__main__":
    for m in VOCAB:
        r = check(m)
        print(m, len(r), "flagged term-fold rows")
