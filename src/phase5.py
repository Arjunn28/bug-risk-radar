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
    s["date_published"] = pd.to_datetime(s["date_published"], utc=True)
    if EPSS_OUT.exists():
        s = s.merge(pd.read_csv(EPSS_OUT), on="cve_id", how="left")
    return s


# ---------------------------------------------------------------- EPSS
def epss():
    s = pd.read_csv(SCORES, usecols=["cve_id", "date_published", "y"])
    pub = pd.to_datetime(s["date_published"], utc=True).dt.tz_localize(None).dt.normalize().to_numpy()
    ids = s["cve_id"].to_numpy()
    score = np.full(len(s), np.nan); pct = np.full(len(s), np.nan); day = np.full(len(s), np.datetime64("NaT"), dtype="datetime64[ns]")
    files = sorted((ROOT / "data" / "raw" / "epss").glob("epss_scores-*.csv.gz"))
    t0 = time.time()
    for f in files:
        d = np.datetime64(f.name[12:22])
        todo = np.isnan(score) & (pub <= d)
        if not todo.any():
            continue
        e = pd.read_csv(f, comment="#", usecols=["cve", "epss", "percentile"]).drop_duplicates("cve").set_index("cve")
        hit = todo & np.isin(ids, e.index.to_numpy())
        if hit.any():
            sel = e.loc[ids[hit]]
            score[hit], pct[hit], day[hit] = sel["epss"].to_numpy(), sel["percentile"].to_numpy(), d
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
    ax.legend(frameon=False); ax.set_title("Test set 2025 to 2026: precision and recall")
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
    ax.set_xlabel("Days from publication to KEV listing"); ax.set_ylabel("Share of exploited CVEs listed (%)")
    ax.legend(frameon=False, loc="lower right"); ax.set_xscale("symlog", linthresh=10); ax.set_xlim(0, 730)
    ax.set_title(f"H3: time to KEV listing by attack vector (log-rank p = {lr.p_value:.3g})")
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


if __name__ == "__main__":
    {"epss": epss, "metrics": metrics, "h2": h2, "sensitivity": sensitivity, "interpret": interpret, "survival": survival}[sys.argv[1]]()
