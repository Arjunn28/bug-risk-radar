"""NVD change history for the H2 robustness analysis (secondary; the pre-registered H2 verdict is unchanged).

  python -m src.nvd_history stage_a        exploited 2021 CVEs: NIST CVSS, CWE or CPE changed after the KEV date?
  python -m src.nvd_history stage_b_fetch  every NIST change from 2021-01-01 to 2022-01-08 (date-range pages)
  python -m src.nvd_history stage_b        point-in-time NIST fields at publication + 7 days, then the H2 rerun

The API key is read from .env (NVD_API_KEY=...) and sent as the apiKey header. It is never printed or saved.
Every response is cached under data/raw/, so a rerun resumes from the cache.
"""
import json
import math
import re
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
import pandas as pd
import requests

ROOT = Path(__file__).resolve().parents[1]
BASE = "https://services.nvd.nist.gov/rest/json/cvehistory/2.0"
CVE_CACHE = ROOT / "data" / "raw" / "nvd_history"
RANGE_CACHE = ROOT / "data" / "raw" / "nvd_history_range"
TAB = ROOT / "reports" / "tables"
NIST = "nvd@nist.gov"
FIELDS = {"cvss": "CVSS", "cwe": "CWE", "cpe": "CPE"}


# ---------------------------------------------------------------- client
def _api_key():
    env = ROOT / ".env"
    if env.exists():
        for line in env.read_text().splitlines():
            if line.startswith("NVD_API_KEY="):
                return line.split("=", 1)[1].strip() or None
    return None


class Client:
    """requests session with the apiKey header, pacing, retries and timeout=60."""

    def __init__(self):
        key = _api_key()
        self.s = requests.Session()
        self.s.headers["User-Agent"] = "student-research-script"
        if key:
            self.s.headers["apiKey"] = key
        self.pace = 1.0 if key else 6.5          # public limit without a key: 5 requests per 30 seconds
        self.has_key = bool(key)
        self.last = 0.0

    def get(self, params):
        for attempt in range(6):
            wait = self.pace - (time.time() - self.last)
            if wait > 0:
                time.sleep(wait)
            self.last = time.time()
            try:
                r = self.s.get(BASE, params=params, timeout=60)
                if r.status_code == 200:
                    return r.json()
                err = f"HTTP {r.status_code}"
            except requests.RequestException as e:
                err = f"{type(e).__name__}: {e}"
            print(f"  retry {attempt + 1} for {params}: {err}", flush=True)
            time.sleep(15 * (attempt + 1))
        raise RuntimeError(f"gave up on {params}")


def fetch_cve(client, cve):
    f = CVE_CACHE / f"{cve}.json"
    if not f.exists():
        CVE_CACHE.mkdir(parents=True, exist_ok=True)
        f.write_text(json.dumps(client.get({"cveId": cve})))
    return json.loads(f.read_text())


def _nist_events(changes):
    out = []
    for c in changes:
        ch = c.get("change", c)
        if ch.get("sourceIdentifier") == NIST:
            out.append(ch)
    return out


def _day(ts):
    t = pd.Timestamp(ts)
    return (t.tz_convert(None) if t.tzinfo else t).normalize()


# ---------------------------------------------------------------- Stage A
def stage_a():
    client = Client()
    print("API key present:", client.has_key, "| pace", client.pace, "s", flush=True)
    c = pd.read_parquet(ROOT / "data" / "processed" / "cves.parquet", columns=["cve_id", "y", "pub_year", "kev_date_added"])
    c = c[(c.pub_year == 2021) & (c.y == 1)].reset_index(drop=True)
    t0 = time.time()
    for i, cve in enumerate(c.cve_id):
        fetch_cve(client, cve)
        if i % 50 == 0:
            print(f"{i}/{len(c)} histories, {time.time() - t0:.0f}s", flush=True)
    rows = []
    for cve, kev in zip(c.cve_id, c.kev_date_added):
        kev_day = _day(kev)
        r = {"cve_id": cve, "kev_date_added": kev_day.date().isoformat(), "nist_events": 0}
        for f in FIELDS:
            for w in ("before_kev", "same_day", "after_kev"):
                r[f"{f}_{w}"] = False
        for ch in _nist_events(fetch_cve(client, cve).get("cveChanges", [])):
            r["nist_events"] += 1
            day = _day(ch["created"])
            when = "after_kev" if day > kev_day else ("same_day" if day == kev_day else "before_kev")
            types = " ".join(d.get("type", "") for d in ch.get("details", [])).upper()
            for f, key in FIELDS.items():
                if key in types:
                    r[f"{f}_{when}"] = True
        rows.append(r)
    h = pd.DataFrame(rows)
    h.to_csv(TAB / "h2_nvd_history_2021_positives.csv", index=False)
    any_after = h[[f"{f}_after_kev" for f in FIELDS]].any(axis=1)
    any_same = h[[f"{f}_same_day" for f in FIELDS]].any(axis=1)
    any_before = h[[f"{f}_before_kev" for f in FIELDS]].any(axis=1)
    summ = {"exploited_2021": len(c), "histories": len(h), "with_any_nist_event": int((h.nist_events > 0).sum()),
            "share_any_field_changed_after_kev": float(any_after.mean()),
            "share_any_field_changed_same_day_as_kev": float(any_same.mean()),
            "share_first_nist_field_only_after_kev": float((any_after & ~any_before & ~any_same).mean()),
            "share_no_nist_field_before_kev_listing": float((~any_before).mean())}
    for f in FIELDS:
        summ[f"share_{f}_changed_after_kev"] = float(h[f"{f}_after_kev"].mean())
        summ[f"share_{f}_changed_same_day"] = float(h[f"{f}_same_day"].mean())
        summ[f"share_{f}_set_before_kev"] = float(h[f"{f}_before_kev"].mean())
    summ["seconds"] = round(time.time() - t0)
    (TAB / "h2_nvd_history_summary.json").write_text(json.dumps(summ, indent=2))
    print(json.dumps(summ, indent=1))


# ---------------------------------------------------------------- Stage B: fetch
WINDOWS = [("2021-01-01T00:00:00.000", "2021-04-30T23:59:59.999"), ("2021-05-01T00:00:00.000", "2021-08-28T23:59:59.999"),
           ("2021-08-29T00:00:00.000", "2021-12-26T23:59:59.999"), ("2021-12-27T00:00:00.000", "2022-01-08T23:59:59.999")]


def stage_b_fetch():
    client = Client()
    print("API key present:", client.has_key, "| pace", client.pace, "s", flush=True)
    RANGE_CACHE.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    for start, end in WINDOWS:
        idx, total = 0, None
        while total is None or idx < total:
            f = RANGE_CACHE / f"{start[:10]}_{end[:10]}_{idx:07d}.json"
            if not f.exists():
                d = client.get({"changeStartDate": start, "changeEndDate": end, "resultsPerPage": 5000, "startIndex": idx})
                f.write_text(json.dumps(d))
            d = json.loads(f.read_text())
            total = d["totalResults"]
            idx += d["resultsPerPage"] if d["resultsPerPage"] else 5000
            print(f"{start[:10]}..{end[:10]}: {min(idx, total)}/{total} changes, {time.time() - t0:.0f}s", flush=True)
    print("done in", round(time.time() - t0), "s")


# ---------------------------------------------------------------- CVSS base score from a vector (standard formulas)
def _roundup(x):
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vec):
    p = dict(kv.split(":") for kv in vec.split("/") if ":" in kv and not kv.startswith("CVSS"))
    av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[p["AV"]]
    ac = {"L": 0.77, "H": 0.44}[p["AC"]]
    changed = p["S"] == "C"
    pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[p["PR"]]
    ui = {"N": 0.85, "R": 0.62}[p["UI"]]
    cia = [{"H": 0.56, "L": 0.22, "N": 0.0}[p[k]] for k in ("C", "I", "A")]
    iss = 1 - (1 - cia[0]) * (1 - cia[1]) * (1 - cia[2])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    expl = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    return _roundup(min(1.08 * (impact + expl), 10)) if changed else _roundup(min(impact + expl, 10))


def cvss2_score(vec):
    p = dict(kv.split(":") for kv in vec.strip("()").split("/") if ":" in kv)
    av = {"L": 0.395, "A": 0.646, "N": 1.0}[p["AV"]]
    ac = {"H": 0.35, "M": 0.61, "L": 0.71}[p["AC"]]
    au = {"M": 0.45, "S": 0.56, "N": 0.704}[p["Au"]]
    c, i, a = ({"N": 0.0, "P": 0.275, "C": 0.660}[p[k]] for k in ("C", "I", "A"))
    impact = 10.41 * (1 - (1 - c) * (1 - i) * (1 - a))
    expl = 20 * av * ac * au
    f = 0 if impact == 0 else 1.176
    return round((0.6 * impact + 0.4 * expl - 1.5) * f, 1)


VEC_RE = re.compile(r"(?:CVSS:\d\.\d/)?(?:[A-Za-z]{1,3}:[A-Za-z]/)+[A-Za-z]{1,3}:[A-Za-z]")
CPE_RE = re.compile(r"cpe:2\.3:[aoh]:[^\s]+")
CWE_RE = re.compile(r"CWE-\d+")


def _version(t):
    m = re.search(r"CVSS V(\d(?:\.\d)?)", t.upper())
    return {"2": "2.0", "3": "3.0"}.get(m.group(1), m.group(1)) if m else None


def reconstruct(events, cutoff):
    """NIST CVSS, CWE and CPE state from history events created on or before `cutoff`."""
    cvss, cwe, cpe = {}, set(), set()
    for ch in sorted(events, key=lambda e: e["created"]):
        if pd.Timestamp(ch["created"]) > cutoff:
            break
        for d in ch.get("details", []):
            t, act = d.get("type", ""), d.get("action", "")
            old, new = d.get("oldValue") or "", d.get("newValue") or ""
            if "CVSS" in t.upper():
                v = _version(t)
                if act == "Removed":
                    cvss.pop(v, None)
                else:
                    m = VEC_RE.search(new)
                    if m:
                        cvss[v] = m.group(0)
            elif t.upper().startswith("CWE"):
                if act in ("Removed", "Changed"):
                    cwe -= set(CWE_RE.findall(old))
                if act in ("Added", "Changed"):
                    cwe |= set(CWE_RE.findall(new))
            elif "CPE" in t.upper():
                if act in ("Removed", "Changed"):
                    cpe -= set(CPE_RE.findall(old))
                if act in ("Added", "Changed"):
                    cpe |= set(CPE_RE.findall(new))
    ver = next((v for v in ("4.0", "3.1", "3.0", "2.0") if v in cvss), None)
    vec = cvss.get(ver)
    score = None
    if vec and ver in ("3.0", "3.1"):
        score = cvss3_score(vec)
    elif vec and ver == "2.0":
        score = cvss2_score(vec)
    parts = "|".join(sorted({x.split(":")[2] for x in cpe}))
    return {"nvd_cvss_version": ver, "nvd_cvss_vector": vec, "nvd_cvss_score": score,
            "nvd_cwe": "|".join(sorted(cwe)) or None, "nvd_has_cpe": bool(cpe), "nvd_cpe_parts": parts or None}


# ---------------------------------------------------------------- Stage B: point-in-time features and the H2 rerun
def stage_b(days=7):
    import scipy.sparse as sp
    from sklearn.preprocessing import OneHotEncoder
    from src.cv import load_static
    from src.evaluate import bootstrap_pr_auc, ci, weighted_ap
    from src.features import FoldFeaturizer
    from src.models import make_ridge
    from src.phase5 import _nist_columns

    # every NIST change event from the cached date-range pages, grouped by CVE
    by_cve = {}
    for f in sorted(RANGE_CACHE.glob("*.json")):
        for ch in _nist_events(json.loads(f.read_text()).get("cveChanges", [])):
            by_cve.setdefault(ch["cveId"], []).append(ch)
    d = load_static()
    meta = pd.read_parquet(ROOT / "data" / "processed" / "cves.parquet", columns=["cve_id", "date_published", "kev_date_added"])
    d = d.merge(meta, on="cve_id", how="left")
    nvd = pd.read_parquet(ROOT / "data" / "processed" / "nvd_enrichment.parquet")
    d = d.merge(nvd, on="cve_id", how="left")
    v = d[d.pub_year == 2021].copy()
    # point-in-time state at publication + `days`
    pit = []
    for cve, pub in zip(v.cve_id, v.date_published):
        cutoff = pd.Timestamp(pub).tz_convert(None) + timedelta(days=days)
        pit.append({"cve_id": cve, **reconstruct(by_cve.get(cve, []), cutoff)})
    pit = pd.DataFrame(pit).set_index("cve_id").loc[v.cve_id].reset_index()
    pit.to_csv(TAB / f"h2_point_in_time_nist_2021_day{days}.csv.gz", index=False, compression="gzip")
    y_v = v.y.to_numpy()
    kev_in_window = (v.kev_date_added.notna() & ((v.kev_date_added - v.date_published).dt.total_seconds() <= days * 86400)).to_numpy()

    # coverage now (current snapshot) vs at publication + days, by label
    cov = pd.DataFrame({"label": np.where(y_v == 1, "exploited", "not exploited"),
                        "cvss_now": v.nvd_cvss_version.notna().to_numpy(), "cvss_pit": pit.nvd_cvss_version.notna().to_numpy(),
                        "cwe_now": v.nvd_cwe.notna().to_numpy(), "cwe_pit": pit.nvd_cwe.notna().to_numpy(),
                        "cpe_now": v.nvd_has_cpe.astype("boolean").fillna(False).to_numpy(), "cpe_pit": pit.nvd_has_cpe.to_numpy()})
    coverage = cov.groupby("label").mean().mul(100).round(1)
    coverage.to_csv(TAB / f"h2_point_in_time_coverage_day{days}.csv")
    # check: the score calculator against the current snapshot
    chk = v[v.nvd_cvss_vector.notna() & v.nvd_cvss_version.isin(["3.0", "3.1", "2.0"])]
    calc = [cvss3_score(x) if ver != "2.0" else cvss2_score(x) for x, ver in zip(chk.nvd_cvss_vector, chk.nvd_cvss_version)]
    score_match = float(np.mean(np.isclose(calc, pd.to_numeric(chk.nvd_cvss_score))))
    # point-in-time vector equal to today's vector, where both exist
    both = v.nvd_cvss_vector.notna().to_numpy() & pit.nvd_cvss_vector.notna().to_numpy()

    def _parts(x):        # the snapshot writes "CVSS:3.1/AV:N/..."; the history writes "AV:N/..." or "(AV:N/...)"
        return tuple(sorted(kv for kv in x.strip("()").split("/") if ":" in kv and not kv.startswith("CVSS")))
    same_vec = float(np.mean([_parts(a) == _parts(b) for a, b in zip(v.nvd_cvss_vector.to_numpy()[both], pit.nvd_cvss_vector.to_numpy()[both])]))

    # H2 rerun: same training as the pre-registered H2 (2010 to 2020, current snapshot), 2021 evaluated with point-in-time fields
    nist_now = _nist_columns(d)
    v_pit = v.drop(columns=[c for c in pit.columns if c != "cve_id"]).merge(pit, on="cve_id", how="left")
    v_pit.index = v.index
    nist_pit = _nist_columns(v_pit)
    tr, va = (d.pub_year < 2021).to_numpy(), (d.pub_year == 2021).to_numpy()
    train, val = d[tr], d[va]
    fe = FoldFeaturizer(use_text=True).fit(train)
    XA_tr = sp.hstack([fe.transform_struct(train), fe.transform_text(train)], format="csr")
    XA_va = sp.hstack([fe.transform_struct(val), fe.transform_text(val)], format="csr")
    groups = {"all NIST fields": list(nist_now.columns),
              "CVSS only": ["nist_severity"] + [f"nist_{k}" for k in ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]],
              "CWE only": ["nist_cwe"], "CPE only": ["nist_cpe", "nist_cpe_application", "nist_cpe_os", "nist_cpe_hardware"]}
    scores = {"day-one only": make_ridge(1.0).fit(XA_tr, train.y).decision_function(XA_va)}
    for g, cols in groups.items():
        enc = OneHotEncoder(handle_unknown="ignore", min_frequency=30).fit(nist_now.loc[tr, cols])
        m = make_ridge(1.0).fit(sp.hstack([XA_tr, enc.transform(nist_now.loc[tr, cols])], format="csr"), train.y)
        scores[f"{g}, today's snapshot"] = m.decision_function(sp.hstack([XA_va, enc.transform(nist_now.loc[va, cols])], format="csr"))
        scores[f"{g}, point in time"] = m.decision_function(sp.hstack([XA_va, enc.transform(nist_pit[cols])], format="csr"))
    rows = []
    enriched = pit.nvd_cvss_version.notna().to_numpy()      # diagnostic: CVEs NIST had already scored by day `days`
    for subset, mask in [("all 2021", np.ones(len(y_v), bool)), (f"2021 without positives listed within {days} days", ~(kev_in_window & (y_v == 1))),
                         (f"2021 CVEs with NIST CVSS by day {days} (diagnostic)", enriched)]:
        yy = y_v[mask]
        b = bootstrap_pr_auc(yy, {k: s[mask] for k, s in scores.items()}, n=1000, seed=42)
        for k in scores:
            lo, hi = ci(b[k] - b["day-one only"]) if k != "day-one only" else (np.nan, np.nan)
            rows.append({"subset": subset, "positives": int(yy.sum()), "features": k, "pr_auc": weighted_ap(yy, scores[k][mask]),
                         "diff_vs_day_one": weighted_ap(yy, scores[k][mask]) - weighted_ap(yy, scores["day-one only"][mask]),
                         "ci_lo": lo, "ci_hi": hi})
    res = pd.DataFrame(rows)
    res.to_csv(TAB / f"h2_point_in_time_day{days}.csv", index=False)
    summ = {"days_after_publication": days, "cves_2021": int(len(v)), "positives_2021": int(y_v.sum()),
            "positives_listed_within_window": int((kev_in_window & (y_v == 1)).sum()),
            "cves_with_nist_history_events": int(sum(c in by_cve for c in v.cve_id)),
            "score_calculator_matches_snapshot": score_match, "pit_vector_parts_equal_today_where_both": same_vec,
            "share_with_nist_cvss_by_day": float(enriched.mean())}
    (TAB / f"h2_point_in_time_summary_day{days}.json").write_text(json.dumps(summ, indent=2))
    pd.set_option("display.width", 220)
    print(json.dumps(summ, indent=1)); print(coverage.to_string()); print(res.round(4).to_string(index=False))


if __name__ == "__main__":
    {"stage_a": stage_a, "stage_b_fetch": stage_b_fetch, "stage_b": stage_b}[sys.argv[1]]()
