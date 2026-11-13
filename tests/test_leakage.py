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
    pub = day(["2022-01-10", "2022-02-01", "2022-02-04", "2022-02-05", "2022-03-01", "2022-06-01", "2022-04-01"])
    kev = day([None, "2022-02-05", None, None, None, "2022-05-01", None])   # B listed 02-05, F listed before its own publish
    vendor = np.array(["acme"] * 6 + [None], dtype=object)                  # last row has no vendor
    kev_cnt, cve_cnt = vendor_history(vendor, pub.to_numpy(), kev.to_numpy())
    # rows: A, B, E, D, C, F, missing-vendor
    assert kev_cnt.tolist() == [0, 0, 0, 0, 1, 1, 0]   # same-day KEV (D) and later KEV not counted; F does not count itself
    assert cve_cnt.tolist() == [0, 1, 2, 3, 4, 5, 0]   # earlier CVEs of the vendor, no labels


def test_vendor_history_never_counts_kev_on_or_after_publish_random():
    rng = np.random.default_rng(1)
    n = 400
    vendor = rng.choice(["a", "b", "c", None], n)
    pub = pd.Timestamp("2022-01-01") + pd.to_timedelta(rng.integers(0, 120, n), unit="D")
    kev = pd.Series(pub + pd.to_timedelta(rng.integers(-30, 30, n), unit="D"))
    kev[rng.random(n) < 0.6] = pd.NaT
    kc, _ = vendor_history(vendor, pub.to_numpy(), kev.to_numpy())
    for i in range(n):
        if vendor[i] is None:
            assert kc[i] == 0
            continue
        same = (vendor == vendor[i]) & kev.notna().to_numpy() & (kev.to_numpy() < pub[i].to_datetime64())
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
        m = (v == v[i]) & ~np.isnat(k) & (k < p[i])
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
