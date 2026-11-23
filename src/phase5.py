"""Phase 5 analysis. Reads the saved test scores (decision 45) and never refits the frozen main models.

  python -m src.phase5 epss          earliest EPSS score on or after publish date for each test CVE
  python -m src.phase5 metrics       test results table, H1 bootstrap, PR curves
  python -m src.phase5 h2            NIST ablation on the pre-registered window
  python -m src.phase5 sensitivity   pre-registered sensitivity runs (ridge, retrained)
  python -m src.phase5 interpret     lasso words, XGBoost SHAP, ridge permutation importance
  python -m src.phase5 survival      H3: Kaplan-Meier by attack vector, log-rank, Cox model
"""
import json
import sys
import time
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
import scipy.sparse as sp  # noqa: E402
from sklearn.metrics import brier_score_loss, precision_recall_curve, roc_auc_score  # noqa: E402

from src.evaluate import bootstrap_pr_auc, ci, topk_per_month, weighted_ap  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
TAB, FIG, SC = ROOT / "reports" / "tables", ROOT / "reports" / "figures", ROOT / "reports" / "test_scores"
SCORES, EPSS_OUT = SC / "test_scores.csv.gz", SC / "epss_first_score.csv.gz"
MATURITY = pd.Timestamp("2026-08-12", tz="UTC")       # 3 months before the 2026-11-12 cutoff
BLUE, ORANGE, GREEN, GRAY, INK, INK2, SURF, GRID = "#2a78d6", "#eb6834", "#1baf7a", "#8a8984", "#0b0b0b", "#52514e", "#fcfcfb", "#e6e5e1"
plt.rcParams.update({"figure.facecolor": SURF, "axes.facecolor": SURF, "axes.edgecolor": GRID, "axes.labelcolor": INK2,
                     "xtick.color": INK2, "ytick.color": INK2, "axes.spines.top": False, "axes.spines.right": False,
                     "axes.grid": True, "grid.color": GRID, "font.size": 12, "axes.titlesize": 15, "axes.titleweight": "bold",
                     "axes.titlelocation": "left"})


def save(fig, name):
    fig.savefig(FIG / f"{name}.png", dpi=200, bbox_inches="tight", facecolor=SURF)
    plt.close(fig)


def load_scores():
    s = pd.read_csv(SCORES)
    s["date_published"] = pd.to_datetime(s["date_published"], utc=True, format="ISO8601")
    if EPSS_OUT.exists():
        s = s.merge(pd.read_csv(EPSS_OUT), on="cve_id", how="left")
    return s


# ---------------------------------------------------------------- EPSS
def epss():
    s = pd.read_csv(SCORES, usecols=["cve_id", "date_published", "y"])
    pub = pd.to_datetime(s["date_published"], utc=True, format="ISO8601").dt.tz_localize(None).dt.normalize().to_numpy()
    ids = s["cve_id"].to_numpy()
    score = np.full(len(s), np.nan); pct = np.full(len(s), np.nan); day = np.full(len(s), np.datetime64("NaT"), dtype="datetime64[ns]")
    files = sorted((ROOT / "data" / "raw" / "epss").glob("epss_scores-*.csv.gz"))
    t0, n_done = time.time(), 0
    for f in files:
        d = np.datetime64(f.name[12:22])
        todo = np.isnan(score) & (pub <= d)
        if not todo.any():
            continue
        e = pd.read_csv(f, skiprows=1, usecols=["cve", "epss", "percentile"])             # first line is the model-version comment
        pos = pd.Index(e["cve"]).get_indexer(ids[todo])              # hash lookup, only for unmatched CVEs
        rows = np.flatnonzero(todo)[pos >= 0]
        if len(rows):
            score[rows], pct[rows], day[rows] = e["epss"].to_numpy()[pos[pos >= 0]], e["percentile"].to_numpy()[pos[pos >= 0]], d
        n_done += 1
        if n_done % 50 == 0:
            print(f"{n_done} files, {np.isnan(score).sum()} test CVEs still unmatched, {time.time() - t0:.0f}s", flush=True)
    gap = (day - pub).astype("timedelta64[D]").astype(float)
    out = pd.DataFrame({"cve_id": ids, "epss": score, "epss_percentile": pct,
                        "epss_date": pd.to_datetime(day).strftime("%Y-%m-%d"), "epss_gap_days": gap})
    out.to_csv(EPSS_OUT, index=False, compression="gzip")
    has = ~np.isnan(score)
    summ = {"test_cves": int(len(s)), "with_epss": int(has.sum()), "without_epss": int((~has).sum()),
            "positives_without_epss": int(((~has) & (s.y.to_numpy() == 1)).sum()),
            "gap_days_median": float(np.nanmedian(gap)), "gap_days_p90": float(np.nanquantile(gap, 0.9)),
            "gap_days_max": float(np.nanmax(gap)), "share_gap_0": float(np.mean(gap[has] == 0)),
            "share_gap_le_1": float(np.mean(gap[has] <= 1)), "share_gap_le_7": float(np.mean(gap[has] <= 7)),
            "positives_gap_median": float(np.nanmedian(gap[s.y.to_numpy() == 1])), "seconds": round(time.time() - t0)}
    (TAB / "epss_timing_gap_summary.json").write_text(json.dumps(summ, indent=2))
    print(json.dumps(summ, indent=1))


# ---------------------------------------------------------------- test metrics and H1
def methods(s, seed=42):
    rnd = np.random.default_rng(seed).random(len(s))
    return {
        "ridge": (s["ridge_cal"].to_numpy(), s["ridge_cal"].to_numpy()),
        "lasso": (s["lasso_cal"].to_numpy(), s["lasso_cal"].to_numpy()),
        "xgboost": (s["xgboost_cal"].to_numpy(), s["xgboost_cal"].to_numpy()),
        "CVSS ranking": (s["cvss_base_score"].fillna(-1).to_numpy(), None),
        "EPSS": (s["epss"].fillna(-1).to_numpy(), s["epss"].fillna(0).to_numpy()),
        "random": (rnd, None),
    }


WINDOWS = {"full test (2025 to 2026)": lambda s: np.ones(len(s), bool), "2025 only": lambda s: (s.pub_year == 2025).to_numpy(),
           "2026 only": lambda s: (s.pub_year == 2026).to_numpy(),
           "excluding last 3 months": lambda s: (s.date_published < MATURITY).to_numpy()}


def metrics():
    s = load_scores()
    rows, boots = [], {}
    for wname, wf in WINDOWS.items():
        m = wf(s); sub = s[m].reset_index(drop=True); y = sub.y.to_numpy()
        ms = methods(sub)
        b = bootstrap_pr_auc(y, {k: v[0] for k, v in ms.items()}, n=1000, seed=42)
        boots[wname] = b
        for k, (score, prob) in ms.items():
            p, r = topk_per_month(sub, score, 100)
            lo, hi = ci(b[k])
            rows.append({"window": wname, "method": k, "n": len(sub), "positives": int(y.sum()),
                         "pr_auc": weighted_ap(y, score), "pr_auc_lo": lo, "pr_auc_hi": hi, "roc_auc": roc_auc_score(y, score),
                         "prec_top100pm": p, "rec_top100pm": r, "brier": brier_score_loss(y, prob) if prob is not None else np.nan})
        rnd20 = np.mean([weighted_ap(y, np.random.default_rng(42 + i).random(len(y))) for i in range(20)])
        rows[-1]["random_mean_of_20_pr_auc"] = rnd20
    res = pd.DataFrame(rows)
    res.to_csv(TAB / "test_results.csv", index=False)

    # H1 (decision 46): ridge minus CVSS ranking on the full test window, paired
    b = boots["full test (2025 to 2026)"]
    full = res[res.window == "full test (2025 to 2026)"].set_index("method")
    diff = b["ridge"] - b["CVSS ranking"]
    lo, hi = ci(diff)
    h1 = {"statistic": "PR-AUC(ridge) - PR-AUC(CVSS ranking), full test window",
          "point": float(full.loc["ridge", "pr_auc"] - full.loc["CVSS ranking", "pr_auc"]), "ci_lo": lo, "ci_hi": hi,
          "bootstrap_mean": float(diff.mean()), "resamples": 1000, "seed": 42, "h1_holds": bool(lo > 0)}
    (TAB / "h1_result.json").write_text(json.dumps(h1, indent=2))
    fig, ax = plt.subplots(figsize=(10, 5))
    ax.hist(diff, bins=40, color=BLUE, alpha=0.85)
    for v in (lo, hi):
        ax.axvline(v, color=INK2, ls="--", lw=1.5)
    ax.axvline(0, color=ORANGE, lw=2)
    ax.set_xlabel("PR-AUC difference, ridge minus CVSS ranking (1,000 paired bootstrap resamples)")
    ax.set_ylabel("Resamples"); ax.grid(axis="x", visible=False)
    ax.set_title(f"H1: ridge beats CVSS ranking by {h1['point']:.3f} PR-AUC (95% CI {lo:.3f} to {hi:.3f})")
    save(fig, "slide_h1_bootstrap_difference")

    # PR curves on the full test window
    ms = methods(s)
    fig, ax = plt.subplots(figsize=(10, 6.2))
    sty = {"ridge": (BLUE, "-"), "xgboost": (ORANGE, "-"), "CVSS ranking": (GRAY, "-"), "EPSS": (GREEN, "-"), "random": (GRAY, ":")}
    for k, (c, ls) in sty.items():
        pr, rc, _ = precision_recall_curve(s.y, ms[k][0])
        ax.plot(rc, pr, color=c, ls=ls, lw=2.2, label=f"{k} (PR-AUC {full.loc[k, 'pr_auc']:.3f})")
    ax.set_xlabel("Recall (share of exploited CVEs caught)"); ax.set_ylabel("Precision"); ax.set_ylim(0, 0.6)
    ax.legend(frameon=False); ax.set_title("Test set 2025 to 2026: precision and recall", pad=28)
    ax.text(0, 1.01, "EPSS uses information from after publication, so it is a reference, not a day-one competitor.",
            transform=ax.transAxes, fontsize=10, color=INK2)
    save(fig, "slide_test_pr_curves")
    print(res.round(4).to_string()); print(json.dumps(h1, indent=1))


# ---------------------------------------------------------------- H2
def _nist_columns(d):
    def parse(v):
        p = {}
        for item in (v or "").split("/"):
            if ":" in item and not item.startswith("CVSS"):
                k, val = item.split(":", 1); p[k] = val
        p.setdefault("C", p.get("VC")); p.setdefault("I", p.get("VI")); p.setdefault("A", p.get("VA"))
        return p
    parts = d["nvd_cvss_vector"].map(lambda v: parse(v) if isinstance(v, str) else {})
    out = pd.DataFrame(index=d.index)
    sc = pd.to_numeric(d["nvd_cvss_score"], errors="coerce")
    out["nist_severity"] = pd.cut(sc, [-0.1, 0.05, 3.95, 6.95, 8.95, 10.1], labels=["none", "low", "medium", "high", "critical"]).astype(str).replace("nan", "not provided")
    for k in ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]:
        out[f"nist_{k}"] = parts.map(lambda p: p.get(k) or "not provided")
    out["nist_cwe"] = d["nvd_cwe"].str.split("|").str[0].fillna("not provided")
    out["nist_cpe"] = np.where(d["nvd_has_cpe"].fillna(False).astype(bool), "provided", "not provided")
    for k, name in [("a", "application"), ("o", "os"), ("h", "hardware")]:
        out[f"nist_cpe_{name}"] = np.where(d["nvd_cpe_parts"].isna(), "not provided", d["nvd_cpe_parts"].fillna("").str.contains(k).map({True: "yes", False: "no"}))
    return out


def h2():
    from sklearn.preprocessing import OneHotEncoder
    from src.cv import load_static
    from src.features import FoldFeaturizer
    from src.label import build_nvd
    from src.models import make_ridge
    build_nvd()                                                       # 2010 to 2026 feeds, with CPE part types
    nvd = pd.read_parquet(ROOT / "data" / "processed" / "nvd_enrichment.parquet")
    d = load_static().merge(nvd, on="cve_id", how="left")
    for c in ["nvd_has_cvss", "nvd_has_cwe", "nvd_has_cpe", "nvd_analyzed"]:
        d[c] = d[c].astype("boolean").fillna(False).astype(bool)
    # recheck the decision-15 rule with the extended feeds (reported, window stays 2021)
    rec = []
    for yv in [2020, 2021, 2022, 2023]:
        g = d[d.pub_year == yv]
        cov = g.groupby("y")[["nvd_analyzed", "nvd_has_cvss", "nvd_has_cwe", "nvd_has_cpe"]].mean().mul(100)
        r = {"pub_year": yv, "analyzed_min": cov["nvd_analyzed"].min()}
        for f in ["nvd_has_cvss", "nvd_has_cwe", "nvd_has_cpe"]:
            r[f"gap_{f[8:]}"] = abs(cov.loc[1, f] - cov.loc[0, f])
        r["qualifies"] = bool(r["analyzed_min"] >= 95 and max(r["gap_cvss"], r["gap_cwe"], r["gap_cpe"]) <= 5)
        rec.append(r)
    rec = pd.DataFrame(rec); rec.to_csv(TAB / "h2_window_recheck_extended_feeds.csv", index=False)
    nist = _nist_columns(d)
    years = [2021]                                                   # decision 47
    pooled_y, sa, sb, per_year = [], [], [], []
    for yv in years:
        tr, va = (d.pub_year < yv).to_numpy(), (d.pub_year == yv).to_numpy()
        train, val = d[tr], d[va]
        fe = FoldFeaturizer(use_text=True).fit(train)
        XA_tr = sp.hstack([fe.transform_struct(train), fe.transform_text(train)], format="csr")
        XA_va = sp.hstack([fe.transform_struct(val), fe.transform_text(val)], format="csr")
        enc = OneHotEncoder(handle_unknown="ignore", min_frequency=30).fit(nist[tr])
        XB_tr, XB_va = sp.hstack([XA_tr, enc.transform(nist[tr])], format="csr"), sp.hstack([XA_va, enc.transform(nist[va])], format="csr")
        a = make_ridge(1.0).fit(XA_tr, train.y).decision_function(XA_va)
        b = make_ridge(1.0).fit(XB_tr, train.y).decision_function(XB_va)
        y = val.y.to_numpy()
        bb = bootstrap_pr_auc(y, {"A": a, "B": b}, n=1000, seed=42)
        lo, hi = ci(bb["B"] - bb["A"])
        per_year.append({"year": yv, "n": len(y), "positives": int(y.sum()), "pr_auc_day_one": weighted_ap(y, a),
                         "pr_auc_with_nist": weighted_ap(y, b), "diff": weighted_ap(y, b) - weighted_ap(y, a), "ci_lo": lo, "ci_hi": hi,
                         "train_rows_without_nist_feed": int((~train.nvd_analyzed).sum())})
        pooled_y.append(y); sa.append(a); sb.append(b)
        pd.DataFrame({"cve_id": val.cve_id, "y": y, "day_one": a, "with_nist": b}).to_csv(SC / f"h2_validation_scores_{yv}.csv.gz", index=False, compression="gzip")
    y, a, b = np.concatenate(pooled_y), np.concatenate(sa), np.concatenate(sb)
    bb = bootstrap_pr_auc(y, {"A": a, "B": b}, n=1000, seed=42)
    diff = bb["B"] - bb["A"]; lo, hi = ci(diff)
    res = {"window_years": years, "statistic": "PR-AUC(day-one + NIST) - PR-AUC(day-one), ridge C=1, pooled",
           "pr_auc_day_one": weighted_ap(y, a), "pr_auc_with_nist": weighted_ap(y, b), "point": weighted_ap(y, b) - weighted_ap(y, a),
           "ci_lo": lo, "ci_hi": hi, "h2_holds": bool(lo <= 0 <= hi), "per_year": per_year,
           "recheck_with_extended_feeds": rec.to_dict(orient="records")}
    (TAB / "h2_result.json").write_text(json.dumps(res, indent=2, default=float))
    fig, ax = plt.subplots(figsize=(10, 5))
    ax.hist(diff, bins=40, color=BLUE, alpha=0.85)
    for v in (lo, hi):
        ax.axvline(v, color=INK2, ls="--", lw=1.5)
    ax.axvline(0, color=ORANGE, lw=2); ax.grid(axis="x", visible=False)
    ax.set_xlabel("PR-AUC difference, day-one + NIST minus day-one (1,000 paired bootstrap resamples, 2021)")
    ax.set_ylabel("Resamples")
    ax.set_title(f"H2: adding NIST fields changes PR-AUC by {res['point']:+.3f} (95% CI {lo:+.3f} to {hi:+.3f})")
    save(fig, "slide_h2_bootstrap_difference")
    print(json.dumps(res, indent=1, default=float)); print(rec.round(2).to_string())


# ---------------------------------------------------------------- sensitivity
def sensitivity():
    from src.final_test import fit_and_score, load_full_static
    cfg = json.loads((ROOT / "config" / "final_config.json").read_text())
    s = load_scores()
    rows, keep = [], {}

    def add(name, test, score, note):
        y = test.y.to_numpy()
        lo, hi = ci(bootstrap_pr_auc(y, {"x": score}, n=1000, seed=42)["x"])
        rows.append({"run": name, "n_test": len(y), "positives": int(y.sum()), "pr_auc": weighted_ap(y, score), "ci_lo": lo, "ci_hi": hi, "note": note})

    add("main ridge (frozen)", s, s.ridge_cal.to_numpy(), "reference")
    d = load_full_static(mask=True)
    tr, te = d[d.pub_year <= 2024], d[d.pub_year >= 2025]
    # (a) drop CNA containers updated after KEV listing
    a_tr, a_te = tr[~tr.updated_after_kev.astype(bool)], te[~te.updated_after_kev.astype(bool)]
    sc, _ = fit_and_score(a_tr, a_te, cfg, ("ridge",)); keep["a"] = (a_te.cve_id, sc["ridge"])
    add("(a) without CNA records updated after KEV", a_te, sc["ridge"], f"dropped {int(tr.updated_after_kev.sum())} train and {int(te.updated_after_kev.sum())} test positives")
    # (c) reference features added back
    for df_ in (tr, te):
        df_.loc[:, "ref_exploit_tag_int"] = df_["ref_has_exploit_tag"].astype(int)
    from src import final_test as ft
    from src.features import FoldFeaturizer
    orig = ft.FoldFeaturizer
    ft.FoldFeaturizer = lambda use_text=True: FoldFeaturizer(use_text=use_text, extra_log=["ref_count"], extra_bin=["ref_exploit_tag_int"])
    try:
        sc, _ = fit_and_score(tr, te, cfg, ("ridge",))
    finally:
        ft.FoldFeaturizer = orig
    keep["c"] = (te.cve_id, sc["ridge"])
    add("(c) reference features added", te, sc["ridge"], "log1p ref_count and ref_has_exploit_tag (current snapshot, may postdate exploitation)")
    # (b) no hindsight masking
    d_raw = load_full_static(mask=False)
    b_tr, b_te = d_raw[d_raw.pub_year <= 2024], d_raw[d_raw.pub_year >= 2025]
    sc, _ = fit_and_score(b_tr, b_te, cfg, ("ridge",)); keep["b"] = (b_te.cve_id, sc["ridge"])
    add("(b) hindsight phrases kept (no masking)", b_te, sc["ridge"], "raw description text and length")
    # (d) label maturity, from the saved main scores
    m = (s.date_published < MATURITY).to_numpy()
    add("(d) excluding last 3 months before cutoff", s[m], s.ridge_cal.to_numpy()[m], "published before 2026-08-12")
    res = pd.DataFrame(rows); res.to_csv(TAB / "sensitivity_results.csv", index=False)
    out = pd.DataFrame({"cve_id": keep["c"][0].to_numpy()})
    for k, (ids, v) in keep.items():
        out = out.merge(pd.DataFrame({"cve_id": ids.to_numpy(), f"ridge_{k}": v}), on="cve_id", how="left")
    out.to_csv(SC / "sensitivity_scores.csv.gz", index=False, compression="gzip")
    print(res.round(4).to_string())


# ---------------------------------------------------------------- interpretability
def interpret():
    import joblib
    from src.final_test import load_full_static
    from src.features import STRUCT_COLS
    fitted = joblib.load(ROOT / "data" / "interim" / "final_models.joblib")
    fe = fitted["featurizer"]
    sn, tn = fe.struct_.get_feature_names_out(), fe.tfidf_.get_feature_names_out()
    co = pd.Series(fitted["lasso"].coef_[0], index=np.concatenate([sn, tn]))
    words = co[len(sn):]
    top_pos, top_neg = words[words > 0].nlargest(25), words[words < 0].nsmallest(15)
    pd.concat([top_pos.rename("coef").to_frame().assign(direction="raises risk"),
               top_neg.rename("coef").to_frame().assign(direction="lowers risk")]).to_csv(TAB / "lasso_top_terms.csv")
    co[:len(sn)][co[:len(sn)] != 0].sort_values().to_csv(TAB / "lasso_structured_coefficients.csv")
    print("lasso nonzero coefficients:", int((co != 0).sum()), "of", len(co))
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(13, 8), gridspec_kw={"width_ratios": [25, 15]})
    a1.barh(top_pos.index[::-1], top_pos.values[::-1], color=BLUE); a1.set_title("Words that raise the score")
    a2.barh(top_neg.index[::-1], top_neg.values[::-1], color=GRAY); a2.set_title("Words that lower it")
    for a in (a1, a2):
        a.grid(axis="y", visible=False); a.set_xlabel("Lasso coefficient (TF-IDF, masked text)")
    fig.suptitle("What the lasso model reads in a day-one description", x=0.02, ha="left", fontsize=16, fontweight="bold")
    fig.tight_layout(); save(fig, "slide_lasso_words")

    d = load_full_static(mask=True)
    te = d[d.pub_year >= 2025].reset_index(drop=True)
    S, T = fe.transform_struct(te), fe.transform_text(te)
    # SHAP for XGBoost: all test positives plus 20,000 random negatives (seed 42)
    import shap
    rng = np.random.default_rng(42)
    idx = np.r_[np.flatnonzero(te.y == 1), rng.choice(np.flatnonzero(te.y == 0), 20000, replace=False)]
    top = fitted["xgb_top5000"]
    X = sp.hstack([S, T[:, top]], format="csr").astype(np.float32)[idx]
    names = np.concatenate([sn, tn[top]])
    t0 = time.time()
    sv = shap.TreeExplainer(fitted["xgboost"]).shap_values(X)
    print(f"SHAP on {X.shape} in {time.time() - t0:.0f}s")
    imp = pd.Series(np.abs(sv).mean(axis=0), index=names).sort_values(ascending=False)
    imp.head(40).rename("mean_abs_shap").to_csv(TAB / "xgboost_shap_importance.csv")
    plt.figure()
    shap.summary_plot(sv, X.toarray(), feature_names=list(names), max_display=20, show=False, plot_size=(11, 8))
    plt.title("XGBoost: features that move the score most (SHAP, test sample)", loc="left", fontweight="bold")
    plt.savefig(FIG / "slide_shap_summary.png", dpi=200, bbox_inches="tight", facecolor=SURF); plt.close("all")
    # permutation importance of structured columns for ridge on the test set
    ridge = fitted["ridge"]
    y = te.y.to_numpy()
    base = weighted_ap(y, ridge.decision_function(sp.hstack([S, T], format="csr")))
    rows = []
    for col in STRUCT_COLS:
        drops = []
        for r in range(5):
            p = te.copy(); p[col] = np.random.default_rng(42 + r).permutation(p[col].to_numpy())
            drops.append(base - weighted_ap(y, ridge.decision_function(sp.hstack([fe.transform_struct(p), T], format="csr"))))
        rows.append({"column": col, "pr_auc_drop_mean": np.mean(drops), "pr_auc_drop_sd": np.std(drops)})
    pi = pd.DataFrame(rows).sort_values("pr_auc_drop_mean", ascending=False)
    pi.to_csv(TAB / "ridge_permutation_importance.csv", index=False)
    print("ridge test PR-AUC", round(base, 4)); print(pi.round(4).to_string(index=False))
    print(top_pos.round(3).to_string()); print(top_neg.round(3).to_string()); print(imp.head(20).round(4).to_string())


# ---------------------------------------------------------------- H3
def survival():
    from lifelines import CoxPHFitter, KaplanMeierFitter
    from lifelines.statistics import multivariate_logrank_test, proportional_hazard_test
    from src.final_test import load_full_static
    d = load_full_static(mask=True)
    c = d[(d.y == 1) & (d.date_published >= pd.Timestamp("2022-01-01", tz="UTC"))].copy()
    c["days"] = c["days_to_kev"].clip(lower=0)
    c["event"] = 1
    av_name = {"N": "network", "A": "adjacent", "L": "local", "P": "physical", "missing": "no CNA vector"}
    c["av"] = c["cvss_av_f"].map(av_name).fillna("other")
    lr = multivariate_logrank_test(c["days"], c["av"], c["event"])
    fig, ax = plt.subplots(figsize=(10.5, 6))
    cols = {"network": BLUE, "local": ORANGE, "adjacent": GREEN, "physical": "#6250d6", "no CNA vector": GRAY}
    km_rows = []
    for g, col in cols.items():
        m = c["av"] == g
        if m.sum() < 5:
            continue
        k = KaplanMeierFitter().fit(c.loc[m, "days"], c.loc[m, "event"], label=f"{g} (n={int(m.sum())})")
        t = np.arange(0, 731)
        ax.step(t, 100 * (1 - k.predict(t).to_numpy()), where="post", color=col, lw=2.4, label=f"{g} (n={int(m.sum())})")
        km_rows.append({"attack_vector": g, "n": int(m.sum()), "median_days": float(k.median_survival_time_),
                        **{f"listed_by_{x}d_pct": round(100 * (1 - float(k.predict(x))), 1) for x in (7, 30, 90, 365)}})
    ax.set_xlabel("Days from publication to KEV listing (log scale)"); ax.set_ylabel("Share of exploited CVEs listed (%)")
    ax.legend(frameon=False, loc="lower right"); ax.set_xscale("symlog", linthresh=10); ax.set_xlim(0, 730)
    ax.set_xticks([0, 1, 7, 30, 90, 365, 730]); ax.set_xticklabels(["0", "1", "7", "30", "90", "365", "730"])
    ax.set_title(f"H3: time to KEV listing by attack vector (log-rank p = {lr.p_value:.2g})", pad=28)
    ax.text(0, 1.01, "Exploited CVEs published 2022-01-01 onward. 2025 to 2026 CVEs are seen only if listed by the cutoff.",
            transform=ax.transAxes, fontsize=10, color=INK2)
    save(fig, "slide_km_by_attack_vector")
    pd.DataFrame(km_rows).to_csv(TAB / "h3_km_by_attack_vector.csv", index=False)

    def design(x):
        out = pd.DataFrame({"cna_score": x["cvss_score_f"], "has_cna_score": x["has_cna_score"],
                            "log_vendor_kev_365d": np.log1p(x["vendor_kev_365d"]), "has_vendor": x["has_vendor"]}, index=x.index)
        for f in ["flag_remote", "flag_unauth", "flag_arbitrary_code", "flag_vpn", "flag_firewall", "flag_gateway"]:
            out[f] = x[f]
        for col, ref in [("cvss_av_f", "N"), ("cvss_ac_f", "L"), ("cvss_pr_f", "N"), ("cvss_ui_f", "N")]:
            dm = pd.get_dummies(x[col], prefix=col.replace("cvss_", "").replace("_f", "")).astype(float)
            out = out.join(dm.drop(columns=[f"{col.replace('cvss_', '').replace('_f', '')}_{ref}"], errors="ignore"))
        out = out.drop(columns=[c for c in out if c.endswith("_missing")])   # identical to 1 - has_cna_score
        out = out.loc[:, out.std() > 0]
        out = out.loc[:, out.sum() >= 5]          # drop near-empty indicators
        out["days"] = np.maximum(x["days"], 0.5)   # half-day floor for same-day listings
        out["event"] = 1
        return out

    res = {}
    for name, sub in [("2022 onward (pre-registered)", c), ("2022 to 2024 (check)", c[c.pub_year <= 2024])]:
        dd = design(sub)
        cph = CoxPHFitter(penalizer=0.01).fit(dd, "days", "event")
        hr = cph.summary[["exp(coef)", "exp(coef) lower 95%", "exp(coef) upper 95%", "p"]].rename(
            columns={"exp(coef)": "hazard_ratio", "exp(coef) lower 95%": "ci_lo", "exp(coef) upper 95%": "ci_hi"})
        ph = proportional_hazard_test(cph, dd, time_transform="rank").summary["p"].rename("ph_test_p")
        hr = hr.join(ph)
        hr.to_csv(TAB / f"h3_cox_{'2022_on' if 'pre' in name else '2022_2024'}.csv")
        res[name] = {"n": len(dd), "concordance": cph.concordance_index_, "table": hr}
        print(f"\n== Cox {name}: n={len(dd)}, concordance {cph.concordance_index_:.3f}"); print(hr.round(3).to_string())
    out = {"logrank_p": lr.p_value, "logrank_stat": lr.test_statistic, "cohort_n": len(c), "km": km_rows,
           "cox_concordance": {k: v["concordance"] for k, v in res.items()}}
    (TAB / "h3_result.json").write_text(json.dumps(out, indent=2, default=float))
    print(json.dumps(out, indent=1, default=float))




# ---------------------------------------------------------------- H2 caveat: NVD change history (decision 53)
def nvd_history():
    """For exploited 2021 CVEs, did NIST add or change CVSS, CWE or CPE after the KEV dateAdded?"""
    from urllib.error import HTTPError, URLError
    from urllib.request import Request, urlopen
    out_dir = ROOT / "data" / "raw" / "nvd_history"
    out_dir.mkdir(parents=True, exist_ok=True)
    c = pd.read_parquet(ROOT / "data" / "processed" / "cves.parquet", columns=["cve_id", "y", "pub_year", "kev_date_added"])
    c = c[(c.pub_year == 2021) & (c.y == 1)].reset_index(drop=True)
    failed, t0 = [], time.time()
    for i, cve in enumerate(c.cve_id):
        f = out_dir / f"{cve}.json"
        if f.exists():
            continue
        for attempt in range(4):
            try:
                req = Request(f"https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId={cve}",
                              headers={"User-Agent": "student-research-script"})
                with urlopen(req, timeout=60) as r:
                    f.write_bytes(r.read())
                break
            except (HTTPError, URLError, TimeoutError) as e:
                time.sleep(30 * (attempt + 1))
                if attempt == 3:
                    failed.append(f"{cve}: {e}")
        time.sleep(6.5)                                   # public limit: 5 requests per 30 seconds
        if i % 25 == 0:
            print(f"{i}/{len(c)} fetched, {time.time() - t0:.0f}s", flush=True)
    rows = []
    for cve, kev in zip(c.cve_id, c.kev_date_added):
        f = out_dir / f"{cve}.json"
        if not f.exists():
            continue
        kev_day = pd.Timestamp(kev).tz_convert(None).normalize() if pd.Timestamp(kev).tzinfo else pd.Timestamp(kev).normalize()
        r = {"cve_id": cve, "kev_date_added": kev_day.date().isoformat()}
        for field, key in [("cvss", "CVSS"), ("cwe", "CWE"), ("cpe", "CPE")]:
            r[f"{field}_after_kev"] = r[f"{field}_same_day"] = r[f"{field}_before_kev"] = False
        for ch in json.loads(f.read_text()).get("cveChanges", []):
            ch = ch.get("change", {})
            if ch.get("sourceIdentifier") != "nvd@nist.gov":
                continue
            day = pd.Timestamp(ch.get("created")).tz_localize(None).normalize() if pd.Timestamp(ch.get("created")).tzinfo is None else pd.Timestamp(ch.get("created")).tz_convert(None).normalize()
            types = " ".join(dt.get("type", "") for dt in ch.get("details", [])).upper()
            for field, key in [("cvss", "CVSS"), ("cwe", "CWE"), ("cpe", "CPE")]:
                if key in types:
                    when = "after_kev" if day > kev_day else ("same_day" if day == kev_day else "before_kev")
                    r[f"{field}_{when}"] = True
        rows.append(r)
    h = pd.DataFrame(rows)
    h.to_csv(TAB / "h2_nvd_history_2021_positives.csv", index=False)
    summ = {"exploited_2021": len(c), "histories_fetched": len(h), "failed": failed, "seconds": round(time.time() - t0)}
    for field in ["cvss", "cwe", "cpe"]:
        summ[f"share_{field}_changed_after_kev"] = float(h[f"{field}_after_kev"].mean())
        summ[f"share_{field}_changed_same_day"] = float(h[f"{field}_same_day"].mean())
    summ["share_any_changed_after_kev"] = float(h[[f"{x}_after_kev" for x in ["cvss", "cwe", "cpe"]]].any(axis=1).mean())
    summ["share_any_nist_field_only_after_kev"] = float((h[[f"{x}_after_kev" for x in ["cvss", "cwe", "cpe"]]].any(axis=1)
                                                         & ~h[[f"{x}_before_kev" for x in ["cvss", "cwe", "cpe"]]].any(axis=1)).mean())
    (TAB / "h2_nvd_history_summary.json").write_text(json.dumps(summ, indent=2))
    print(json.dumps(summ, indent=1))


# ---------------------------------------------------------------- H2 caveat: per-field ablation (decision 53)
def h2_fields():
    from sklearn.preprocessing import OneHotEncoder
    from src.cv import load_static
    from src.features import FoldFeaturizer
    from src.models import make_ridge
    nvd = pd.read_parquet(ROOT / "data" / "processed" / "nvd_enrichment.parquet")
    d = load_static().merge(nvd, on="cve_id", how="left")
    nist = _nist_columns(d)
    groups = {"CVSS only": ["nist_severity"] + [f"nist_{k}" for k in ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]],
              "CWE only": ["nist_cwe"], "CPE only": ["nist_cpe", "nist_cpe_application", "nist_cpe_os", "nist_cpe_hardware"],
              "all NIST fields": list(nist.columns)}
    tr, va = (d.pub_year < 2021).to_numpy(), (d.pub_year == 2021).to_numpy()
    train, val = d[tr], d[va]
    fe = FoldFeaturizer(use_text=True).fit(train)
    XA_tr = sp.hstack([fe.transform_struct(train), fe.transform_text(train)], format="csr")
    XA_va = sp.hstack([fe.transform_struct(val), fe.transform_text(val)], format="csr")
    y = val.y.to_numpy()
    scores = {"day-one only": make_ridge(1.0).fit(XA_tr, train.y).decision_function(XA_va)}
    for g, cols in groups.items():
        enc = OneHotEncoder(handle_unknown="ignore", min_frequency=30).fit(nist.loc[tr, cols])
        Xtr = sp.hstack([XA_tr, enc.transform(nist.loc[tr, cols])], format="csr")
        Xva = sp.hstack([XA_va, enc.transform(nist.loc[va, cols])], format="csr")
        scores[g] = make_ridge(1.0).fit(Xtr, train.y).decision_function(Xva)
    b = bootstrap_pr_auc(y, scores, n=1000, seed=42)
    rows = []
    for g in scores:
        lo, hi = ci(b[g] - b["day-one only"])
        rows.append({"features": g, "pr_auc": weighted_ap(y, scores[g]), "diff_vs_day_one": weighted_ap(y, scores[g]) - weighted_ap(y, scores["day-one only"]),
                     "ci_lo": lo if g != "day-one only" else np.nan, "ci_hi": hi if g != "day-one only" else np.nan})
    res = pd.DataFrame(rows); res.to_csv(TAB / "h2_per_field_2021.csv", index=False)
    print(res.round(4).to_string(index=False))


# ---------------------------------------------------------------- sensitivity extensions (decision 54)
def sensitivity_extra():
    s = load_scores()
    sens = pd.read_csv(SC / "sensitivity_scores.csv.gz")
    s = s.merge(sens, on="cve_id", how="left")
    a_mask = ~s.updated_after_kev.astype(bool).to_numpy()
    d_mask = (s.date_published < MATURITY).to_numpy()
    runs = [("main ridge (frozen)", np.ones(len(s), bool), "ridge_cal"),
            ("(a) without CNA records updated after KEV, retrained", a_mask, "ridge_a"),
            ("(a) subset, frozen main ridge", a_mask, "ridge_cal"),
            ("(b) hindsight phrases kept, retrained", np.ones(len(s), bool), "ridge_b"),
            ("(c) reference features added, retrained", np.ones(len(s), bool), "ridge_c"),
            ("(d) excluding last 3 months, frozen main ridge", d_mask, "ridge_cal")]
    rows = []
    for name, m, col in runs:
        y, sc = s.y.to_numpy()[m], s[col].to_numpy()[m]
        lo, hi = ci(bootstrap_pr_auc(y, {"x": sc}, n=1000, seed=42)["x"])
        pr, base = weighted_ap(y, sc), y.mean()
        rows.append({"run": name, "n": int(m.sum()), "positives": int(y.sum()), "base_rate": base, "pr_auc": pr, "ci_lo": lo, "ci_hi": hi,
                     "lift_over_base_rate": pr / base, "roc_auc": roc_auc_score(y, sc)})
    res = pd.DataFrame(rows); res.to_csv(TAB / "sensitivity_results_extended.csv", index=False)
    print(res.round(4).to_string(index=False))
    # H1 on the run (a) subset
    sub = s[a_mask]; y = sub.y.to_numpy(); cv = sub.cvss_base_score.fillna(-1).to_numpy()
    h = {}
    for label, col in [("retrained ridge (a)", "ridge_a"), ("frozen main ridge", "ridge_cal")]:
        b = bootstrap_pr_auc(y, {"r": sub[col].to_numpy(), "c": cv}, n=1000, seed=42)
        lo, hi = ci(b["r"] - b["c"])
        h[label] = {"point": weighted_ap(y, sub[col].to_numpy()) - weighted_ap(y, cv), "ci_lo": lo, "ci_hi": hi, "h1_holds_on_subset": bool(lo > 0)}
    (TAB / "h1_on_subset_a.json").write_text(json.dumps(h, indent=2))
    print(json.dumps(h, indent=1))
    # share of exploited CVEs whose CNA record was updated after KEV listing, by year
    c = pd.read_parquet(ROOT / "data" / "processed" / "cves.parquet", columns=["y", "pub_year", "updated_after_kev"])
    share = c[c.y == 1].groupby("pub_year").agg(exploited=("y", "size"), cna_updated_after_kev=("updated_after_kev", "sum"))
    share["share_pct"] = (100 * share.cna_updated_after_kev / share.exploited).round(1)
    share.to_csv(TAB / "cna_updated_after_kev_by_year.csv")
    print(share.to_string())


if __name__ == "__main__" and sys.argv[1] not in ("lasso_chart", "epss_compare", "xgb_diagnosis", "shap_chart", "budget_chart", "edited_chart", "h2_hindsight_chart"):
    {"epss": epss, "metrics": metrics, "h2": h2, "sensitivity": sensitivity, "interpret": interpret, "survival": survival,
     "nvd_history": nvd_history, "h2_fields": h2_fields, "sensitivity_extra": sensitivity_extra}[sys.argv[1]]()


# ---------------------------------------------------------------- Phase 5 additions (decisions 58 to 60)
def lasso_chart():
    """Lasso slide chart: display filter only (training document frequency >= 50). The model is unchanged."""
    import joblib
    from src.final_test import load_full_static
    fitted = joblib.load(ROOT / "data" / "interim" / "final_models.joblib")
    fe = fitted["featurizer"]
    sn, tn = fe.struct_.get_feature_names_out(), fe.tfidf_.get_feature_names_out()
    d = load_full_static(mask=True)
    train = d[d.pub_year <= 2024]
    B = (fe.transform_text(train) > 0).tocsr()
    docs = np.asarray(B.sum(axis=0)).ravel()
    expl = np.asarray(B[np.flatnonzero(train.y.to_numpy() == 1)].sum(axis=0)).ravel()
    co = fitted["lasso"].coef_[0][len(sn):]
    t = pd.DataFrame({"term": tn, "coef": co, "train_docs": docs, "train_exploited": expl})
    t["train_exploit_rate_pct"] = (100 * t.train_exploited / t.train_docs).round(2)
    keep = t[(t.coef != 0) & (t.train_docs >= 50)]
    pos, neg = keep[keep.coef > 0].nlargest(25, "coef"), keep[keep.coef < 0].nsmallest(15, "coef")
    pd.concat([pos.assign(direction="raises risk"), neg.assign(direction="lowers risk")]).to_csv(TAB / "lasso_top_terms_df50.csv", index=False)
    print(f"nonzero terms {(t.coef != 0).sum()}, with training docs >= 50: {len(keep)}")
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(13, 8), gridspec_kw={"width_ratios": [25, 15]})
    a1.barh(pos.term[::-1], pos.coef[::-1], color=BLUE); a1.set_title("Words that raise the score")
    a2.barh(neg.term[::-1], neg.coef[::-1], color=GRAY); a2.set_title("Words that lower it")
    for a in (a1, a2):
        a.grid(axis="y", visible=False); a.set_xlabel("Lasso coefficient (TF-IDF, masked text)")
    fig.suptitle("What the lasso model reads in a day-one description", x=0.02, ha="left", fontsize=16, fontweight="bold", y=1.0)
    fig.text(0.02, 0.955, "Only words seen in at least 50 training descriptions are shown (display filter; the model is unchanged).",
             fontsize=10, color=INK2)
    fig.tight_layout(rect=(0, 0, 1, 0.95)); save(fig, "slide_lasso_words")
    print(pos[["term", "coef", "train_docs", "train_exploited"]].round(2).to_string(index=False))
    print(neg[["term", "coef", "train_docs", "train_exploited"]].round(2).to_string(index=False))


def epss_compare():
    """Secondary comparison (decision 59): ridge minus EPSS, paired bootstrap. EPSS uses post-publication information."""
    from src.evaluate import bootstrap_topk
    s = load_scores()
    ms = methods(s)
    y = s.y.to_numpy()
    sc = {"ridge": ms["ridge"][0], "EPSS": ms["EPSS"][0]}
    b = bootstrap_pr_auc(y, sc, n=1000, seed=42)
    bt = bootstrap_topk(s, sc, k=100, n=1000, seed=42)
    res = {"caveat": "Secondary comparison. EPSS is computed from information available after publication (earliest score on or after the "
                     "publish day, median gap 1 day, 99.5% within 1 day), so it is not a strict day-one competitor.", "resamples": 1000, "seed": 42}
    pr_r, pr_e = weighted_ap(y, sc["ridge"]), weighted_ap(y, sc["EPSS"])
    d = b["ridge"] - b["EPSS"]; lo, hi = ci(d)
    res["pr_auc"] = {"ridge": pr_r, "epss": pr_e, "diff": pr_r - pr_e, "ci_lo": lo, "ci_hi": hi}
    for m_ in ("precision", "recall"):
        p_r, r_r = topk_per_month(s, sc["ridge"], 100); p_e, r_e = topk_per_month(s, sc["EPSS"], 100)
        pt = {"precision": (p_r, p_e), "recall": (r_r, r_e)}[m_]
        dd = bt["ridge"][m_] - bt["EPSS"][m_]; lo, hi = ci(dd)
        res[f"{m_}_top100_per_month"] = {"ridge": pt[0], "epss": pt[1], "diff": pt[0] - pt[1], "ci_lo": lo, "ci_hi": hi}
    for name, win in [("2025 only", s.pub_year == 2025), ("2026 only", s.pub_year == 2026)]:
        sub = s[win.to_numpy()].reset_index(drop=True); ys = sub.y.to_numpy(); m2 = methods(sub)
        bb = bootstrap_pr_auc(ys, {"ridge": m2["ridge"][0], "EPSS": m2["EPSS"][0]}, n=1000, seed=42)
        lo, hi = ci(bb["ridge"] - bb["EPSS"])
        res[f"pr_auc_{name.split()[0]}"] = {"diff": weighted_ap(ys, m2["ridge"][0]) - weighted_ap(ys, m2["EPSS"][0]), "ci_lo": lo, "ci_hi": hi}
    (TAB / "ridge_vs_epss_secondary.json").write_text(json.dumps(res, indent=2))
    print(json.dumps(res, indent=1))


def xgb_diagnosis():
    """Why does XGBoost fall from PR-AUC 0.063 (2025) to 0.009 (2026)? Compare its top SHAP features across the two years."""
    import joblib
    import shap
    from scipy.stats import ks_2samp
    from src.final_test import load_full_static
    fitted = joblib.load(ROOT / "data" / "interim" / "final_models.joblib")
    fe, top = fitted["featurizer"], fitted["xgb_top5000"]
    sn, tn = fe.struct_.get_feature_names_out(), fe.tfidf_.get_feature_names_out()
    names = np.concatenate([sn, tn[top]])
    d = load_full_static(mask=True)
    te = d[d.pub_year >= 2025].reset_index(drop=True)
    X = sp.hstack([fe.transform_struct(te), fe.transform_text(te)[:, top]], format="csr").astype(np.float32).tocsc()
    imp = pd.read_csv(TAB / "xgboost_shap_importance.csv", index_col=0)
    feats = list(imp.index[:10])
    yr = te.pub_year.to_numpy()
    rng = np.random.default_rng(42)
    sample = {y_: rng.choice(np.flatnonzero(yr == y_), 8000, replace=False) for y_ in (2025, 2026)}
    expl = shap.TreeExplainer(fitted["xgboost"])
    sv = {y_: expl.shap_values(X[sample[y_]]) for y_ in sample}
    rows = []
    for f in feats:
        j = int(np.flatnonzero(names == f)[0]); col = X[:, j].toarray().ravel()
        a, b = col[yr == 2025], col[yr == 2026]
        rows.append({"feature": f, "mean_2025": a.mean(), "mean_2026": b.mean(), "share_nonzero_2025": (a != 0).mean(), "share_nonzero_2026": (b != 0).mean(),
                     "ks_statistic": ks_2samp(a, b).statistic, "mean_shap_2025": sv[2025][:, j].mean(), "mean_shap_2026": sv[2026][:, j].mean(),
                     "mean_abs_shap_2025": np.abs(sv[2025][:, j]).mean(), "mean_abs_shap_2026": np.abs(sv[2026][:, j]).mean()})
    tab = pd.DataFrame(rows); tab.to_csv(TAB / "xgb_2026_top_shap_features_by_year.csv", index=False)
    pd.set_option("display.width", 220); print(tab.round(3).to_string(index=False))
    margin = te["xgboost_raw"] if "xgboost_raw" in te else None
    s = load_scores()
    out = {}
    for y_ in (2025, 2026):
        g = s[s.pub_year == y_]
        raw = g.xgboost_raw.to_numpy(); top500 = g.assign(r=raw).nlargest(500, "r")
        out[y_] = {"mean_margin": float(raw.mean()), "share_with_cna_score": float(g.has_cna_score.mean()),
                   "top500_exploited": int(top500.y.sum()), "top500_share_with_cna_score": float(top500.has_cna_score.mean()),
                   "top500_median_cvss": float(top500.cvss_base_score.median()), "exploited_median_rank_pct": float((pd.Series(raw).rank(pct=True)[g.y.to_numpy() == 1]).median())}
    full = load_full_static(mask=True)
    for y_ in (2025, 2026):
        g = full[full.pub_year == y_]
        out[y_]["top_assigners"] = g.assigner.value_counts(normalize=True).head(6).round(3).to_dict()
        out[y_]["median_n_versions"] = float(g.n_versions.median())
        out[y_]["cvss_version_mix"] = g.cvss_version_f.value_counts(normalize=True).round(3).to_dict()
    # assigners that dominate XGBoost's top 500 in 2026
    g = s[s.pub_year == 2026].merge(full[["cve_id", "assigner"]], on="cve_id")
    t5 = g.nlargest(500, "xgboost_raw")
    out["top500_2026_assigners"] = t5.assigner.value_counts().head(6).to_dict()
    out["top500_2026_exploited_by_assigner"] = t5.groupby("assigner").y.sum().loc[t5.assigner.value_counts().head(6).index].to_dict()
    (TAB / "xgb_2026_diagnosis.json").write_text(json.dumps(out, indent=2, default=float))
    print(json.dumps(out, indent=1, default=float))


# ---------------------------------------------------------------- SHAP chart with plain labels (decision 63)
_CVSS = {"av": ("attack vector", {"N": "network", "A": "adjacent", "L": "local", "P": "physical"}),
         "ac": ("attack complexity", {"L": "low", "H": "high"}), "pr": ("privileges required", {"N": "none", "L": "low", "H": "high"}),
         "ui": ("user interaction", {"N": "none", "R": "required"}), "s": ("scope", {"U": "unchanged", "C": "changed"}),
         "c": ("confidentiality impact", {"N": "none", "L": "low", "H": "high"}), "i": ("integrity impact", {"N": "none", "L": "low", "H": "high"}),
         "a": ("availability impact", {"N": "none", "L": "low", "H": "high"}), "at": ("attack requirements", {"N": "none", "P": "present"})}
_FIXED = {"std__cvss_score_f": "CNA CVSS base score", "log__n_versions": "Affected versions, count (log)",
          "log__n_products": "Affected products, count (log)", "log__n_vendors": "Affected vendors, count (log)",
          "log__desc_len": "Description length (log)", "log__vendor_kev_365d": "Vendor KEV entries, last 365 days",
          "log__vendor_cve_365d": "Vendor CVEs, last 365 days", "bin__has_cna_score": "Has a CNA score", "bin__has_vendor": "Has a vendor name",
          "bin__flag_remote": "Text says: remote", "bin__flag_unauth": "Text says: unauthenticated",
          "bin__flag_arbitrary_code": "Text says: arbitrary code", "bin__flag_vpn": "Text says: VPN",
          "bin__flag_firewall": "Text says: firewall", "bin__flag_gateway": "Text says: gateway"}


def pretty_feature(name):
    """Plain-English label for a model feature name (display only)."""
    if name in _FIXED:
        return _FIXED[name]
    if name.startswith("cat__assigner_f_"):
        return "CNA: " + name[len("cat__assigner_f_"):].replace("_", " ").title()
    if name.startswith("cat__vendor_f_"):
        return "Vendor: " + name[len("cat__vendor_f_"):].title()
    if name.startswith("cat__cwe_first_"):
        return "CNA weakness: " + name[len("cat__cwe_first_"):]
    if name.startswith("cat__pub_month_s_"):
        return "Publication month: " + name[len("cat__pub_month_s_"):]
    if name.startswith("cat__cvss_version_f_"):
        return "CNA CVSS version: " + name[len("cat__cvss_version_f_"):]
    if name.startswith("cat__cvss_"):
        key, _, val = name[len("cat__cvss_"):].partition("_f_")
        label, vals = _CVSS.get(key, (key, {}))
        return f"CVSS {label}: {vals.get(val, val)}"
    return f'Word: "{name}"'                       # a TF-IDF term


def shap_chart():
    """Redraw the XGBoost SHAP summary with plain labels. Same saved model and same seed-42 sample as `interpret`."""
    import joblib
    import shap
    from src.final_test import load_full_static
    fitted = joblib.load(ROOT / "data" / "interim" / "final_models.joblib")
    fe, top = fitted["featurizer"], fitted["xgb_top5000"]
    sn, tn = fe.struct_.get_feature_names_out(), fe.tfidf_.get_feature_names_out()
    names = np.concatenate([sn, tn[top]])
    te = load_full_static(mask=True)
    te = te[te.pub_year >= 2025].reset_index(drop=True)
    rng = np.random.default_rng(42)
    idx = np.r_[np.flatnonzero(te.y == 1), rng.choice(np.flatnonzero(te.y == 0), 20000, replace=False)]
    X = sp.hstack([fe.transform_struct(te), fe.transform_text(te)[:, top]], format="csr").astype(np.float32)[idx]
    sv = shap.TreeExplainer(fitted["xgboost"]).shap_values(X)
    # proof that nothing changed: the recomputed importances must equal the saved table
    saved = pd.read_csv(TAB / "xgboost_shap_importance.csv", index_col=0)["mean_abs_shap"]
    now = pd.Series(np.abs(sv).mean(axis=0), index=names).loc[saved.index]
    assert np.allclose(now.to_numpy(), saved.to_numpy(), atol=1e-4), "SHAP values differ from the saved importance table"
    print(f"recomputed mean |SHAP| matches the saved table for all {len(saved)} listed features (max diff {np.abs(now - saved).max():.2e})")
    order = np.argsort(-np.abs(sv).mean(axis=0))[:20]
    pretty = [pretty_feature(n) for n in names[order]]
    assert len(set(pretty)) == len(pretty), pretty
    np.savez_compressed(ROOT / "data" / "interim" / "xgboost_shap_top20.npz", shap=sv[:, order], x=X[:, order].toarray(), names=names[order], pretty=np.array(pretty))
    saved.to_frame().assign(label=[pretty_feature(n) for n in saved.index]).to_csv(TAB / "xgboost_shap_importance.csv")
    plt.figure()
    shap.summary_plot(sv[:, order], X[:, order].toarray(), feature_names=pretty, max_display=20, show=False, plot_size=(11, 8))
    plt.title("XGBoost: features that move the score most (SHAP, test sample)", loc="left", fontweight="bold")
    plt.savefig(FIG / "slide_shap_summary.png", dpi=200, bbox_inches="tight", facecolor=SURF); plt.close("all")
    print("\n".join(f"{n:40s} <- {r}" for n, r in zip(pretty, names[order])))


# ---------------------------------------------------------------- budget and edited-after-listing charts (decision 66)
def budget_chart():
    """Recall at a monthly review budget of 25 to 500 CVEs, from the saved test scores (no refits)."""
    s = load_scores()
    ms = methods(s)
    ks = list(range(25, 501, 25))
    curves = {"Bug Risk Radar (ridge)": ms["ridge"][0], "EPSS": ms["EPSS"][0], "CVSS ranking": ms["CVSS ranking"][0]}
    out = {}
    for name, sc in curves.items():
        pr = [topk_per_month(s, sc, k) for k in ks]
        out[name] = {"recall": [round(r, 4) for _, r in pr], "precision": [round(p, 4) for p, _ in pr]}
    rnd = [[topk_per_month(s, np.random.default_rng(42 + i).random(len(s)), k) for k in ks] for i in range(20)]
    out["Random"] = {"recall": [round(float(np.mean([d[j][1] for d in rnd])), 4) for j in range(len(ks))],
                     "precision": [round(float(np.mean([d[j][0] for d in rnd])), 4) for j in range(len(ks))]}
    data = {"title": "The 100-bug budget", "budgets_per_month": ks, "methods": out, "test_rows": int(len(s)),
            "exploited": int(s.y.sum()), "months": int(s.assign(m=s.pub_year * 100 + s.pub_month).m.nunique()),
            "test_window": "CVEs published 2025-01-01 to 2026-11-12",
            "note": "Recall = share of the test set's exploited CVEs found in the top k CVEs of each month. "
                    "EPSS uses information from after publication; random is the mean of 20 draws."}
    (TAB / "budget_curve.json").write_text(json.dumps(data, indent=2))
    fig, ax = plt.subplots(figsize=(10.5, 6.2))
    sty = {"Bug Risk Radar (ridge)": (BLUE, "-", 2.8), "EPSS": (GREEN, "-", 2.2), "CVSS ranking": (GRAY, "-", 2.2), "Random": (GRAY, ":", 2.0)}
    j = ks.index(100)
    for name, (c, ls, lw) in sty.items():
        r = np.array(out[name]["recall"]) * 100
        ax.plot(ks, r, color=c, ls=ls, lw=lw, marker="o" if ls == "-" else None, ms=4, label=f"{name}: {r[j]:.0f}% at 100")
        ax.plot([100], [r[j]], "o", color=c, ms=8, mec=SURF, mew=1.5)
    ax.axvline(100, color=ORANGE, lw=1.6, ls="--")
    ax.text(103, 97, "100 per month", color=INK2, fontsize=10, va="top")
    ax.set_xlim(0, 510); ax.set_ylim(0, 100)
    ax.set_xlabel("Monthly review budget (CVEs looked at per month)"); ax.set_ylabel("Exploited CVEs caught (%)")
    ax.legend(frameon=False, loc="upper right")
    ax.set_title("The 100-bug budget: how many exploited bugs each method catches", pad=28)
    ax.text(0, 1.012, f"Test set 2025 to 2026: {int(s.y.sum())} exploited among {len(s):,} CVEs. EPSS uses information from after publication.",
            transform=ax.transAxes, fontsize=10, color=INK2)
    save(fig, "slide_100_bug_budget")
    print(json.dumps({k: {"recall_at_100": v["recall"][j], "recall_at_50": v["recall"][1], "recall_at_250": v["recall"][9]} for k, v in out.items()}, indent=1))


def edited_chart():
    """Share of exploited CVEs whose CNA record changed after KEV listing, by year (saved table)."""
    t = pd.read_csv(TAB / "cna_updated_after_kev_by_year.csv")
    t = t[t.pub_year >= 2012]
    fig, ax = plt.subplots(figsize=(11, 5.6))
    cols = [BLUE if y <= 2024 else "#9ec5f4" for y in t.pub_year]
    ax.bar(t.pub_year.astype(int), t.share_pct, color=cols, width=0.7)
    for y, r in zip(t.pub_year, t.itertuples()):
        ax.text(int(y), r.share_pct + 1, f"{r.share_pct:.0f}%", ha="center", va="bottom", fontsize=10, color=INK2)
    ax.set_xticks(range(2012, 2027, 2)); ax.set_ylim(0, 80); ax.grid(axis="x", visible=False)
    ax.set_ylabel("Exploited CVEs whose CNA record\nchanged after KEV listing (%)")
    ax.set_title("Edited after listing: half of recent exploited CVEs changed after KEV", pad=28)
    ax.text(0, 1.012, "CNA record update date later than the KEV date added. Light bars (2025, 2026) can still rise.",
            transform=ax.transAxes, fontsize=10, color=INK2)
    save(fig, "slide_edited_after_listing")
    print(t.to_string(index=False))


# ---------------------------------------------------------------- H2 hindsight chart (decision 70)
def h2_hindsight_chart():
    """2021 PR-AUC difference vs day-one with 95% CI: today's snapshot vs NIST fields as of day 7 (saved table only)."""
    r = pd.read_csv(TAB / "h2_point_in_time_day7.csv")
    r = r[r.subset == "all 2021"]
    groups = ["all NIST fields", "CVSS only", "CWE only", "CPE only"]
    fig, ax = plt.subplots(figsize=(10.5, 5.6))
    for k, (suffix, c, off, lab) in enumerate([("today's snapshot", BLUE, 0.16, "Today's NVD database"),
                                               ("point in time", ORANGE, -0.16, "As it stood 7 days after publication")]):
        for i, g in enumerate(groups):
            row = r[r.features == f"{g}, {suffix}"].iloc[0]
            y = len(groups) - 1 - i + off
            ax.plot([row.ci_lo, row.ci_hi], [y, y], color=c, lw=2.6)
            ax.plot([row.diff_vs_day_one], [y], "o", color=c, ms=9, mec=SURF, mew=1.5, label=lab if i == 0 else None)
            ax.text(row.diff_vs_day_one, y + 0.07, f"{row.diff_vs_day_one:+.3f}", ha="center", va="bottom", fontsize=10, color=INK2)
    ax.axvline(0, color=INK2, lw=1.2)
    ax.set_yticks(range(len(groups))); ax.set_yticklabels([g.replace("all NIST fields", "All NIST fields").replace(" only", "") for g in groups[::-1]])
    ax.set_xlabel("PR-AUC change from adding NIST fields to the day-one model (2021, 95% CI)")
    ax.grid(axis="y", visible=False); ax.legend(frameon=False, loc="lower right")
    ax.set_xlim(min(r.ci_lo.min(), -0.04) - 0.005, r.ci_hi.max() + 0.015)
    ax.set_ylim(-0.5, len(groups) - 0.5)
    ax.set_title("NIST data looks useful today, not on the day it mattered", pad=28)
    ax.text(0, 1.012, "Ridge trained on 2010 to 2020, scored on 2021 CVEs (215 exploited). Right of the line means NIST helped.",
            transform=ax.transAxes, fontsize=10, color=INK2)
    save(fig, "slide_h2_hindsight")


if __name__ == "__main__" and sys.argv[1] in ("lasso_chart", "epss_compare", "xgb_diagnosis", "shap_chart", "budget_chart", "edited_chart", "h2_hindsight_chart"):
    {"lasso_chart": lasso_chart, "epss_compare": epss_compare, "xgb_diagnosis": xgb_diagnosis, "shap_chart": shap_chart,
     "budget_chart": budget_chart, "edited_chart": edited_chart, "h2_hindsight_chart": h2_hindsight_chart}[sys.argv[1]]()
