"""Leakage tests. Run from the repo root: python -m pytest"""
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

import src.features as F
from src.cv import FOLDS, expanding_folds, run_cv
from src.features import FORBIDDEN, STRUCT_COLS, FoldFeaturizer, mask_hindsight, vendor_history

ROOT = Path(__file__).resolve().parents[1]
REAL = ROOT / "data" / "processed" / "cves.parquet"


def synthetic(per_year=40):
    """Small frame with every column the featurizer needs. Each year has its own marker word."""
    rng = np.random.default_rng(0)
    rows = []
    for year in range(2010, 2025):
        for i in range(per_year):
            rows.append({
                "pub_year": year, "pub_month": 1 + i % 12, "y": int(i % 20 == 0),
                "has_cna_score": i % 2,
                "text_main": f"common words here marker{year} " + " ".join(rng.choice(["alpha", "beta", "gamma"], 3)),
            })
    d = pd.DataFrame(rows)
    for c in F.NUM_LOG + F.NUM_STD + F.BINARY:
        if c not in d:
            d[c] = rng.integers(0, 5, len(d))
    d["pub_year"] = d["pub_year"].astype(int)
    for c in F.CAT:
        if c not in d:
            d[c] = rng.choice(["a", "b", "c"], len(d))
    d["cvss_av_f"] = rng.choice(["N", "L"], len(d)); d["cvss_pr_f"] = rng.choice(["N", "H"], len(d))
    d["cvss_score_f"] = rng.random(len(d)) * 10
    return d


def test_vectorizer_never_sees_validation_years():
    d = synthetic()
    for name, tr, va in expanding_folds(d):
        val_year = int(d.iloc[va]["pub_year"].iloc[0])
        fe = FoldFeaturizer(use_text=True).fit(d.iloc[tr])
        vocab = fe.tfidf_.vocabulary_
        assert f"marker{val_year}" not in vocab, f"{name}: validation-year word leaked into the vocabulary"
        assert f"marker{val_year - 1}" in vocab                  # sanity: training years are used
        assert max(fe.fit_years_) < val_year and min(fe.fit_years_) == 2010


def test_harness_fits_only_on_training_years(monkeypatch):
    d = synthetic()
    seen = []
    original = FoldFeaturizer.fit

    def spy(self, df):
        seen.append((int(df["pub_year"].min()), int(df["pub_year"].max())))
        return original(self, df)

    monkeypatch.setattr(FoldFeaturizer, "fit", spy)

    def fn(train, val, seed):
        fe = FoldFeaturizer(use_text=True)
        fe.fit(train)
        return np.asarray(fe.transform(val).sum(axis=1)).ravel()

    run_cv(d, {"spy": dict(fn=fn, brier=False)}, subsets=("all",))
    assert seen == [(2010, last_train) for _, last_train, _ in FOLDS]
    assert all(mx < val for (_, mx), (_, _, val) in zip(seen, FOLDS))


def test_vendor_history_hand_computed():
    day = pd.to_datetime
    pub = day(["2022-01-10", "2022-02-01", "2022-02-04", "2022-02-05", "2022-03-01", "2022-06-01", "2022-04-01", "2023-07-01"])
    kev = day([None, "2022-02-05", None, None, None, "2022-05-01", None, None])  # B listed 02-05, F listed before its own publish
    vendor = np.array(["acme"] * 6 + [None, "acme"], dtype=object)            # row 7 has no vendor; H is > 365 days later
    kev_cnt, cve_cnt = vendor_history(vendor, pub.to_numpy(), kev.to_numpy())
    # rows: A, B, E, D, C, F, missing-vendor, H
    assert kev_cnt.tolist() == [0, 0, 0, 0, 1, 1, 0, 0]   # same-day and later KEV not counted; F not itself; H outside window
    assert cve_cnt.tolist() == [0, 1, 2, 3, 4, 5, 0, 0]   # vendor CVEs in the 365 days before, no labels; H window is empty


def test_vendor_history_never_counts_kev_on_or_after_publish_random():
    rng = np.random.default_rng(1)
    n = 400
    vendor = rng.choice(["a", "b", "c", None], n)
    pub = pd.Timestamp("2022-01-01") + pd.to_timedelta(rng.integers(0, 900, n), unit="D")   # spans more than the window
    kev = pd.Series(pub + pd.to_timedelta(rng.integers(-30, 30, n), unit="D"))
    kev[rng.random(n) < 0.6] = pd.NaT
    kc, _ = vendor_history(vendor, pub.to_numpy(), kev.to_numpy())
    for i in range(n):
        if vendor[i] is None:
            assert kc[i] == 0
            continue
        p_i = pub[i].to_datetime64()
        same = ((vendor == vendor[i]) & kev.notna().to_numpy() & (kev.to_numpy() < p_i)
                & (kev.to_numpy() >= p_i - np.timedelta64(365, "D")))
        same[i] = False                                  # never the CVE itself
        assert kc[i] == same.sum()


@pytest.mark.skipif(not REAL.exists(), reason="processed data not present")
def test_vendor_history_real_data():
    d = pd.read_parquet(REAL, columns=["cve_id", "vendor", "date_published", "kev_date_added"])
    pub, kev = F._day(d["date_published"]), F._day(d["kev_date_added"])
    kc, _ = vendor_history(d["vendor"].to_numpy(), pub.to_numpy(), kev.to_numpy())
    assert (kc[(pub < F.KEV_LAUNCH).to_numpy()] == 0).all()       # KEV launched 2021-11-03
    rng = np.random.default_rng(2)
    v, p, k = d["vendor"].to_numpy(), pub.to_numpy(), kev.to_numpy()
    for i in rng.choice(np.flatnonzero(d["vendor"].notna().to_numpy()), 500, replace=False):
        m = (v == v[i]) & ~np.isnat(k) & (k < p[i]) & (k >= p[i] - np.timedelta64(365, "D"))
        m[i] = False
        assert kc[i] == m.sum()


def test_masking_phrases_and_flag():
    s = pd.Series([
        "Exploited in the wild by attackers.",
        "Vendor is aware of a report that attacks exist.",
        "This flaw has been exploited.",
        "An attacker can read a report.",
        "Operators are aware of the issue.",
    ])
    out = mask_hindsight(s)
    assert "wild" not in out[0].lower() and "exploited" not in out[0].lower()
    assert "aware" not in out[1].lower()                          # "aware of a report" is masked as a phrase
    assert "exploited" not in out[2].lower()
    assert "report" in out[3] and "aware" in out[4]                # single common words stay
    assert s.str.contains(F.HIND_RE).tolist() == [True, True, True, False, False]


def test_generic_exploited_wording_is_not_masked():
    keep = pd.Series(["An attacker can be exploited remotely.", "This could be exploited by a local user.",
                      "Successful exploitation may allow code execution."])
    assert not keep.str.contains(F.HIND_RE).any()
    assert (mask_hindsight(keep) == keep).all()
    hit = pd.Series(["The flaw was exploited by attackers.", "The bug is being exploited.", "It is actively exploited.",
                     "Reports of exploited in the wild.", "Devices have been exploited."])
    assert hit.str.contains(F.HIND_RE).all()
    assert not mask_hindsight(hit).str.contains("exploited", case=False).any()


def test_labels_and_hindsight_flag_never_features():
    assert not (set(STRUCT_COLS) & FORBIDDEN)
    assert "declared_exploited" not in STRUCT_COLS


def test_vendor_aliases_do_not_chain_and_merge():
    assert not (set(F.VENDOR_ALIASES) & set(F.VENDOR_ALIASES.values()))      # no alias points to another alias
    d = synthetic().head(3).assign(vendor=["apache", "apache software foundation", None], description="x",
                                   cvss_base_score=np.nan, cna_cwe=None, assigner="a", cvss_version=None, cvss_av=None,
                                   cvss_ac=None, cvss_pr=None, cvss_ui=None, cvss_s=None, cvss_c=None, cvss_i=None,
                                   cvss_a=None, date_published=pd.Timestamp("2022-01-01", tz="UTC"),
                                   kev_date_added=pd.NaT)
    out = F.add_static_features(d.drop(columns=[c for c in ["has_cna_score", "cvss_score_f"] if c in d]))
    assert out["vendor"].tolist()[:2] == ["apache software foundation"] * 2


def test_no_year_column_is_a_feature():
    """Year is for splitting only. pub_month_s (seasonality) is allowed."""
    assert not [c for c in STRUCT_COLS if "year" in c.lower()]


def test_sentence_removal_matches_flag_exactly():
    s = pd.Series([
        "Use after free in WebKit. Apple is aware of a report that this issue may have been exploited. Fixed in iOS 17.",
        "Some bugs showed memory corruption and with enough effort some of these could have been exploited to run code.",
        "A crafted file causes a crash.",
        "The flaw has been exploited in the wild by botnets. Upgrade to 2.1.",
    ])
    out = mask_hindsight(s)
    flagged = s.str.contains(F.HIND_RE)
    assert flagged.tolist() == [True, False, False, True]          # hypothetical "could have been" is not flagged
    assert ((out != s) == flagged).all()                           # only flagged rows change
    assert not out.str.contains(F.HIND_RE).any()                   # nothing hindsight survives
    assert out[0] == "Use after free in WebKit. Fixed in iOS 17."  # the whole Apple sentence goes, no "Apple is" remnant
    assert out[3] == "Upgrade to 2.1."


def test_desc_len_uses_masked_text():
    import inspect
    assert 'd["text_main"].str.len()' in inspect.getsource(F.add_static_features)


def test_main_model_embeddings_are_masked():
    import inspect
    from src import cv
    assert "load_embeddings(load_static())" in inspect.getsource(cv.get_embeddings)       # default masked=True
    assert inspect.signature(__import__("src.embed", fromlist=["x"]).load_embeddings).parameters["masked"].default is True


def test_empty_fallback_keeps_text_without_phrases():
    s = pd.Series(["Bitcoin Core before 24.1 is slow, as exploited in the wild in May 2020."])
    assert mask_hindsight(s, empty_fallback=False)[0] == ""
    out = mask_hindsight(s, empty_fallback=True)[0]
    assert out and "wild" not in out and "Bitcoin Core" in out


def test_phrase_rule_needs_whole_words():
    assert not pd.Series(["SQL injection in the wildcard query cases."]).str.contains(F.HIND_RE).any()
    assert pd.Series(["Seen in the wild."]).str.contains(F.HIND_RE).all()


def test_clause_fallback_examples():
    a = 'Bug in IME, aka "Microsoft IME Elevation of Privilege Vulnerability," as exploited in the wild in 2014.'
    b = "Crafted .eps document causes command execution, as exploited in the wild in (for example) April 2017."
    out = mask_hindsight(pd.Series([a, b]), empty_fallback=True)
    assert out[0] == 'Bug in IME, aka "Microsoft IME Elevation of Privilege Vulnerability".'
    assert out[1] == "Crafted .eps document causes command execution."


def test_importing_models_does_not_load_xgboost_or_torch():
    """Decision 42: the MLP process must never load xgboost. Both are imported lazily inside their runners."""
    import subprocess, sys
    code = "import sys; import src.models, src.run_core; print('xgboost' in sys.modules, 'torch' in sys.modules)"
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True).stdout.split()[-2:]
    assert out == ["False", "False"]


def test_weighted_ap_matches_sklearn():
    from sklearn.metrics import average_precision_score
    from src.evaluate import weighted_ap, bootstrap_pr_auc
    rng = np.random.default_rng(3)
    y = (rng.random(3000) < 0.05).astype(int)
    s = np.round(rng.random(3000) + y * 0.3, 2)                     # rounding creates ties
    w = rng.integers(0, 4, 3000).astype(float)
    assert abs(weighted_ap(y, s) - average_precision_score(y, s)) < 1e-12
    assert abs(weighted_ap(y, s, w) - average_precision_score(y, s, sample_weight=w)) < 1e-12
    b = bootstrap_pr_auc(y, {"a": s, "b": -s}, n=50)
    assert b["a"].shape == (50,) and b["a"].mean() > b["b"].mean()


def test_bootstrap_topk_point_matches_topk_per_month_without_resampling():
    from src.evaluate import bootstrap_topk, topk_per_month
    rng = np.random.default_rng(5)
    n = 4000
    df = pd.DataFrame({"y": (rng.random(n) < 0.05).astype(int), "pub_year": 2025, "pub_month": rng.integers(1, 7, n)})
    s = rng.random(n) + df.y * 0.4
    b = bootstrap_topk(df, {"s": s}, k=50, n=30)
    p, r = topk_per_month(df, s.to_numpy(), 50)
    assert abs(b["s"]["precision"].mean() - p) < 0.05 and abs(b["s"]["recall"].mean() - r) < 0.08


def test_pretty_feature_labels_are_plain():
    from src.phase5 import pretty_feature
    assert pretty_feature("cat__assigner_f_microsoft") == "CNA: Microsoft"
    assert pretty_feature("log__vendor_kev_365d") == "Vendor KEV entries, last 365 days"
    assert pretty_feature("cat__cvss_ui_f_R") == "CVSS user interaction: required"
    assert pretty_feature("cross site") == 'Word: "cross site"'
    for raw in ["cat__vendor_f_apple", "std__cvss_score_f", "bin__flag_vpn", "cat__cwe_first_CWE-79", "cat__pub_month_s_5"]:
        assert "__" not in pretty_feature(raw)


def test_cvss_calculators_match_reference_scores():
    from src.nvd_history import cvss2_score, cvss3_score
    assert cvss3_score("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    assert cvss3_score("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H") == 7.8
    assert cvss3_score("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    assert cvss2_score("AV:N/AC:M/Au:N/C:C/I:C/A:C") == 9.3
    assert cvss2_score("AV:N/AC:L/Au:N/C:P/I:P/A:P") == 7.5
    assert cvss2_score("(AV:N/AC:L/Au:N/C:N/I:N/A:P)") == 5.0


def test_reconstruct_respects_cutoff_and_removals():
    from src.nvd_history import reconstruct
    ev = [
        {"created": "2021-03-01T10:00:00", "details": [
            {"action": "Added", "type": "CVSS V3.1", "newValue": "NIST AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
            {"action": "Added", "type": "CWE", "newValue": "NIST CWE-79"},
            {"action": "Added", "type": "CPE Configuration", "newValue": "OR\n *cpe:2.3:a:acme:app:1.0:*:*:*:*:*:*:*"}]},
        {"created": "2021-03-20T10:00:00", "details": [
            {"action": "Changed", "type": "CWE", "oldValue": "NIST CWE-79", "newValue": "NIST CWE-787"},
            {"action": "Added", "type": "CPE Configuration", "newValue": "OR\n *cpe:2.3:o:acme:os:2:*:*:*:*:*:*:*"}]},
    ]
    early = reconstruct(ev, pd.Timestamp("2021-03-08"))
    assert early["nvd_cvss_score"] == 9.8 and early["nvd_cwe"] == "CWE-79" and early["nvd_cpe_parts"] == "a"
    late = reconstruct(ev, pd.Timestamp("2021-04-01"))
    assert late["nvd_cwe"] == "CWE-787" and late["nvd_cpe_parts"] == "a|o"
    assert reconstruct(ev, pd.Timestamp("2021-02-01"))["nvd_cvss_version"] is None
