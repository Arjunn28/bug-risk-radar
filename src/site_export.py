"""Export small JSON files for the website in docs/ (decision 74). Reads saved scores and the saved models only.

  python -m src.site_export

Writes docs/assets/budget.json and docs/assets/lasso_text.json. Never refits a model and never rescores the
test set for evaluation; the text-only percentile table applies the frozen lasso to the saved test text.
"""
import json
import math
from collections import Counter
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import ENGLISH_STOP_WORDS
import numpy as np
import pandas as pd

from src.features import CONNECTOR_RE, HIND_RE, PAST_PATTERN, SENT_SPLIT, STRICT_PATTERNS, mask_hindsight
from src.phase5 import load_scores, methods

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "docs" / "assets"
TAB = ROOT / "reports" / "tables"


def within_month_ranks(s, score, seed=42):
    """Rank inside each calendar month, using the same seeded tie-break as evaluate.topk_per_month."""
    tie = np.random.default_rng(seed).random(len(s))
    ym = (s["pub_year"].to_numpy() * 100 + s["pub_month"].to_numpy()).astype(int)
    rank = np.empty(len(s), dtype=int)
    for m in np.unique(ym):
        idx = np.flatnonzero(ym == m)
        order = idx[np.lexsort((tie[idx], -np.asarray(score, dtype=float)[idx]))]
        rank[order] = np.arange(1, len(idx) + 1)
    return rank


def budget():
    s = load_scores()
    ms = methods(s)
    curve = json.loads((TAB / "budget_curve.json").read_text())
    ranks = {name: within_month_ranks(s, ms[key][0]) for name, key in [("ridge", "ridge"), ("epss", "EPSS"), ("cvss", "CVSS ranking")]}
    pos = np.flatnonzero(s.y.to_numpy() == 1)
    # check: share of exploited CVEs with rank <= k equals the saved recall curve at every budget
    for name, label in [("ridge", "Bug Risk Radar (ridge)"), ("epss", "EPSS"), ("cvss", "CVSS ranking")]:
        for k, r in zip(curve["budgets_per_month"], curve["methods"][label]["recall"]):
            got = round(float((ranks[name][pos] <= k).mean()), 4)
            assert got == r, f"{name} at {k}: {got} vs saved {r}"
    meta = pd.read_parquet(ROOT / "data" / "processed" / "cves.parquet", columns=["cve_id", "vendor_raw", "vendor", "assigner"]).set_index("cve_id")
    sub = s.iloc[pos].reset_index(drop=True)
    vend = meta.reindex(sub.cve_id)
    vendor = vend.vendor_raw.where(vend.vendor.notna(), None).fillna("vendor not given").str.strip().to_numpy()
    months = sorted({f"{y}-{m:02d}" for y, m in zip(s.pub_year, s.pub_month)})
    mi = {m: i for i, m in enumerate(months)}
    per_month = s.groupby(["pub_year", "pub_month"]).size()
    full = per_month.iloc[:-1]                                       # 2026-11 is partial (cutoff 2026-11-12)
    rng = np.random.default_rng(42)
    out = {
        "note": "Exploited test CVEs (2025-01-01 to 2026-11-12) with their rank inside their publication month. "
                "A CVE is caught at budget k if its rank is k or better. Random uses the expected curve.",
        "n_test": int(len(s)), "n_exploited": int(len(pos)), "months": months,
        "avg_per_full_month": round(float(full.mean()), 1), "full_months": int(len(full)),
        "budgets": curve["budgets_per_month"],
        "recall": {k: curve["methods"][v]["recall"] for k, v in
                   [("ridge", "Bug Risk Radar (ridge)"), ("epss", "EPSS"), ("cvss", "CVSS ranking"), ("random", "Random")]},
        "cves": {"id": sub.cve_id.tolist(), "vendor": [str(v) for v in vendor],
                 "month": [mi[f"{y}-{m:02d}"] for y, m in zip(sub.pub_year, sub.pub_month)],
                 "rank_ridge": ranks["ridge"][pos].tolist(), "rank_epss": ranks["epss"][pos].tolist(),
                 "rank_cvss": ranks["cvss"][pos].tolist()},
        "random_order": rng.permutation(len(pos)).tolist(),
    }
    (ASSETS / "budget.json").write_text(json.dumps(out, separators=(",", ":")))
    return out


# ---------------------------------------------------------------- text-only lasso scoring (Python reference)
N_DOCS = 220911          # training rows 2010 to 2024 for the final model


def text_model():
    """Frozen vectorizer, the lasso's text weights and the idf recomputed in float64 from document counts.

    sklearn stores idf in float32. The demo (and this reference) recompute it in float64 from the counts:
    idf = ln((1 + n) / (1 + df)) + 1, which equals sklearn's float32 value after rounding.
    """
    fitted = joblib.load(ROOT / "data" / "interim" / "final_models.joblib")
    fe = fitted["featurizer"]
    n_struct = len(fe.struct_.get_feature_names_out())
    tfidf = fe.tfidf_
    df = np.rint((1 + N_DOCS) / np.exp(tfidf.idf_.astype(float) - 1) - 1).astype(int)
    idf64 = np.log((1 + N_DOCS) / (1 + df)) + 1
    rel = float(np.max(np.abs(idf64 - tfidf.idf_.astype(float)) / tfidf.idf_))
    assert rel < 2e-7, f"document counts do not reproduce sklearn's idf (relative difference {rel:.2e})"
    print(f"idf from counts vs sklearn float32: max relative difference {rel:.2e}")
    return tfidf, fitted["lasso"].coef_[0][n_struct:].astype(float), df, idf64


def reference_score(desc, tfidf, coef, idf64):
    """float64 text-only score: mask, sklearn's analyzer, sublinear tf, float64 idf, l2 norm, dot with lasso weights."""
    text = mask_hindsight(pd.Series([desc]))[0]
    counts = Counter(t for t in tfidf.build_analyzer()(text) if t in tfidf.vocabulary_)
    if not counts:
        return 0.0, text
    idx = np.array([tfidf.vocabulary_[t] for t in counts])
    w = (1.0 + np.log(np.array(list(counts.values()), dtype=float))) * idf64[idx]
    w = w / math.sqrt(float(np.sum(w * w)))
    return float(np.sum(coef[idx] * w)), text


def lasso_text():
    from src.final_test import load_full_static
    tfidf, coef, df, idf64 = text_model()
    terms = tfidf.get_feature_names_out()
    n_docs = N_DOCS
    nz = np.flatnonzero(coef != 0)
    d = load_full_static(mask=True)
    te = d[d.pub_year >= 2025].reset_index(drop=True)
    scores = np.asarray(tfidf.transform(te.text_main) @ coef).ravel()
    pct_grid = np.round(np.arange(0, 100.5, 0.5), 1)
    raw = pd.read_parquet(ROOT / "data" / "processed" / "cves.parquet", columns=["cve_id", "description", "y", "pub_year", "assigner"])
    # examples come only from the 2025 to 2026 test set (never seen in training)
    ex_ids = {"sharepoint": "CVE-2025-53770", "citrixbleed2": "CVE-2025-5777"}
    # typical non-exploited example: a 2025 Wordfence cross-site scripting CVE closest to the median text score
    te_s = te.assign(text_score=scores)
    cand = te_s[(te_s.y == 0) & (te_s.pub_year == 2025)]
    cand = cand[(cand.assigner == "Wordfence") & cand.description.str.contains("Cross-Site Scripting")]
    ex_ids["typical"] = cand.iloc[(cand.text_score - np.median(scores)).abs().argsort()].cve_id.iloc[0]
    ri = raw.set_index("cve_id")
    assert all(ri.pub_year[v] >= 2025 for v in ex_ids.values())
    examples = {k: {"id": v, "exploited": bool(ri.y[v]), "text": ri.description[v]} for k, v in ex_ids.items()}
    out = {
        "note": "Text-only demo of the frozen lasso (TF-IDF of the masked description). The full model also uses the CNA score, vendor and more.",
        "n_docs": n_docs, "sublinear_tf": True, "ngram_range": [1, 2], "token_pattern": "(?u)\\b\\w\\w+\\b", "lowercase": True,
        "vocab": "\n".join(terms), "df": df.tolist(),
        "coef_index": nz.tolist(), "coef_value": [float(x) for x in coef[nz]],
        "masking": {"strict_patterns": STRICT_PATTERNS, "past_pattern": PAST_PATTERN, "flags": "i",
                    "sentence_split": SENT_SPLIT.pattern, "connector": CONNECTOR_RE.pattern},
        "percentiles": {"pct": pct_grid.tolist(), "score": [float(x) for x in np.percentile(scores, pct_grid)]},
        "test_set": "CVEs published 2025-01-01 to 2026-11-12", "examples": examples,
        # display only: the reader hides stop words and terms in fewer than 50 training documents
        "display": {"stop_words": sorted(ENGLISH_STOP_WORDS), "min_df": 50},
    }
    (ASSETS / "lasso_text.json").write_text(json.dumps(out, separators=(",", ":")))
    return out, scores


def og_image():
    """1200 x 630 social preview built from the saved budget curve (reports/tables/budget_curve.json)."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    curve = json.loads((TAB / "budget_curve.json").read_text())
    ks = curve["budgets_per_month"]
    lines = [("Bug Risk Radar (ridge)", "Bug Risk Radar", "#d9480f", 4.0), ("EPSS", "EPSS", "#6b7280", 2.4),
             ("CVSS ranking", "Sorting by severity", "#9aa0a8", 2.4), ("Random", "Random", "#c4c7cc", 2.0)]
    fig = plt.figure(figsize=(12, 6.3), dpi=100, facecolor="#faf8f4")
    fig.text(0.055, 0.86, "You can fix 100. Which 100?", fontsize=40, family="serif", color="#17191e")
    fig.text(0.055, 0.78, "Share of exploited 2025 to 2026 bugs caught, by bugs reviewed per month",
             fontsize=17, color="#4c525d")
    ax = fig.add_axes([0.075, 0.12, 0.64, 0.6], facecolor="#faf8f4")
    j = ks.index(100)
    for key, name, color, lw in lines:
        r = curve["methods"][key]["recall"]
        ax.plot(ks, [100 * x for x in r], color=color, lw=lw, label=name)
    ax.legend(loc="upper left", fontsize=14, frameon=True, facecolor="#faf8f4", edgecolor="none", framealpha=1, labelcolor="#17191e").set_zorder(5)
    ax.grid(False)
    ax.axvline(100, color="#17191e", lw=1, ls=(0, (3, 3)))
    ours, sev = curve["methods"]["Bug Risk Radar (ridge)"]["recall"][j], curve["methods"]["CVSS ranking"]["recall"][j]
    ax.scatter([100, 100], [100 * ours, 100 * sev], color=["#d9480f", "#9aa0a8"], s=70, zorder=3)
    ax.set_xlim(0, ks[-1]); ax.set_ylim(0, 100)
    ax.set_xticks([25, 100, 250, 500]); ax.set_yticks([0, 25, 50, 75, 100])
    ax.set_yticklabels([f"{v}%" for v in [0, 25, 50, 75, 100]])
    ax.tick_params(labelsize=13, colors="#4c525d")
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    fig.text(0.78, 0.50, f"{100 * ours:.0f}%", fontsize=64, color="#d9480f", fontweight="bold", family="monospace")
    fig.text(0.78, 0.44, "Bug Risk Radar at 100", fontsize=15, color="#17191e")
    fig.text(0.78, 0.27, f"{100 * sev:.0f}%", fontsize=48, color="#6b7280", fontweight="bold", family="monospace")
    fig.text(0.78, 0.22, "sorting by severity", fontsize=15, color="#4c525d")
    fig.savefig(ASSETS / "og.png", dpi=100, facecolor=fig.get_facecolor())
    plt.close(fig)


if __name__ == "__main__":
    ASSETS.mkdir(parents=True, exist_ok=True)
    b = budget()
    print("budget.json: exploited", b["n_exploited"], "| avg per full month", b["avg_per_full_month"], "over", b["full_months"],
          "| recall at 100:", {k: v[b["budgets"].index(100)] for k, v in b["recall"].items()})
    og_image()
    o, sc = lasso_text()
    print("lasso_text.json: vocab", len(o["df"]), "| nonzero weights", len(o["coef_index"]), "| examples", {k: v["id"] for k, v in o["examples"].items()})
    for f in ("budget.json", "lasso_text.json"):
        p = ASSETS / f
        print(f, round(p.stat().st_size / 1024), "KB")
