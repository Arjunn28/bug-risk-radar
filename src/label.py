"""Join KEV labels, filter, and build near-duplicate group ids.

Run from the repo root after parse_cves: python -m src.label
Writes data/processed/cves.parquet and data/processed/label_report.json.
"""
import json
import lzma
import re
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "raw"
INTERIM = ROOT / "data" / "interim"
PROCESSED = ROOT / "data" / "processed"


def load_kev():
    d = json.loads((RAW / "kev" / "known_exploited_vulnerabilities.json").read_text())
    kev = pd.DataFrame(d["vulnerabilities"])
    kev = kev.rename(columns={"cveID": "cve_id", "dateAdded": "kev_date_added",
                              "vendorProject": "kev_vendor", "product": "kev_product",
                              "knownRansomwareCampaignUse": "kev_ransomware"})
    kev["kev_date_added"] = pd.to_datetime(kev["kev_date_added"], utc=True)
    return kev[["cve_id", "kev_date_added", "kev_vendor", "kev_product", "kev_ransomware"]], d


def add_groups(df):
    """Group key: assigner + publish day + vendor + product. Missing vendor or product = own group."""
    day = df["date_published"].dt.strftime("%Y-%m-%d")
    key = df["assigner"].fillna("") + "|" + day + "|" + df["vendor"].fillna("") + "|" + df["product"].fillna("")
    missing = df["vendor"].isna() | df["product"].isna()
    key = key.where(~missing, "single|" + df["cve_id"])
    df["group_id"] = pd.factorize(key)[0]
    return df


NIST = "nvd@nist.gov"
NVD_CVSS = [("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")]


def build_nvd():
    """NIST-added CVSS, CWE and CPE per CVE. For the H2 check only, never the main model.

    Only entries sourced from nvd@nist.gov count. cisaExploitAdd is never read.
    """
    rows = []
    for f in sorted((RAW / "nvd").glob("CVE-*.json.xz")):
        for it in json.load(lzma.open(f))["cve_items"]:
            ver = score = vec = None
            for key, v in NVD_CVSS:  # newest NIST-sourced version
                hit = [m for m in it.get("metrics", {}).get(key, []) if m.get("source") == NIST]
                if hit:
                    ver, score, vec = v, hit[0]["cvssData"].get("baseScore"), hit[0]["cvssData"].get("vectorString")
                    break
            cwes, nist_weak = [], False
            for w in it.get("weaknesses") or []:
                if w.get("source") == NIST:
                    nist_weak = True  # counts NVD-CWE-Other and noinfo too
                    cwes += re.findall(r"CWE-\d+", " ".join(d.get("value", "") for d in w.get("description", [])))
            crit = [m.get("criteria") for c in it.get("configurations") or []
                    for n in c.get("nodes", []) for m in n.get("cpeMatch", []) if m.get("criteria")]
            has_cpe = bool(crit)
            parts = "|".join(sorted({x.split(":")[2] for x in crit if x.count(":") >= 2}))   # a, o, h
            rows.append({"cve_id": it["id"], "nvd_vuln_status": it.get("vulnStatus"),
                         "nvd_cvss_version": ver, "nvd_cvss_score": score, "nvd_cvss_vector": vec,
                         "nvd_cwe": "|".join(dict.fromkeys(cwes)) or None, "nvd_has_weakness": nist_weak,
                         "nvd_has_cpe": has_cpe, "nvd_cpe_parts": parts or None})
    nvd = pd.DataFrame(rows).drop_duplicates("cve_id")
    nvd["nvd_has_cvss"] = nvd["nvd_cvss_version"].notna()
    nvd["nvd_has_cwe"] = nvd["nvd_cwe"].notna()
    nvd["nvd_analyzed"] = nvd["nvd_vuln_status"].isin(["Analyzed", "Modified"])
    nvd.to_parquet(PROCESSED / "nvd_enrichment.parquet", index=False)
    print(f"saved nvd_enrichment.parquet: {nvd.shape}")


def main():
    cutoff = json.loads((RAW / "cutoff.json").read_text())["cutoff_date"]
    cves = pd.read_parquet(INTERIM / "cna_all.parquet")
    kev, kev_raw = load_kev()
    rep = {"cutoff_date": cutoff, "kev_catalog_version": kev_raw.get("catalogVersion"),
           "kev_entries": int(len(kev)), "cvelist_files": int(len(cves))}

    # duplicates and parse errors
    rep["duplicate_cve_ids"] = int(cves["cve_id"].duplicated().sum())
    rep["parse_errors"] = int(cves["parse_error"].notna().sum()) if "parse_error" in cves else 0
    cves = cves.drop_duplicates("cve_id")
    rep["state_counts"] = cves["state"].value_counts(dropna=False).to_dict()

    # KEV attrition, in the same order as the row filters
    kev_ids = set(kev["cve_id"])
    in_list = cves[cves["cve_id"].isin(kev_ids)]
    rep["kev_missing_from_cvelist"] = int(len(kev_ids - set(cves["cve_id"])))
    pub = in_list[in_list["state"] == "PUBLISHED"]
    rep["kev_not_published_state"] = int(len(in_list) - len(pub))
    pre2010 = pub[pub["date_published"].dt.year < 2010]
    rep["kev_pre_2010"] = int(len(pre2010))
    post = pub[pub["date_published"].dt.year >= 2010]
    rep["kev_no_english_description"] = int(post["description"].isna().sum())

    # row filters
    n0 = len(cves)
    df = cves[cves["state"] == "PUBLISHED"]
    rep["dropped_not_published"] = n0 - len(df)
    df = df[df["date_published"].notna() & (df["date_published"].dt.year >= 2010)]
    rep["dropped_pre_2010_or_no_date"] = n0 - rep["dropped_not_published"] - len(df)
    n1 = len(df)
    df = df[df["description"].notna()]
    rep["dropped_no_english_description"] = n1 - len(df)
    df = df.copy()

    # labels
    df = df.merge(kev, on="cve_id", how="left")
    df["y"] = df["kev_date_added"].notna().astype(int)
    df["days_to_kev_raw"] = (df["kev_date_added"] - df["date_published"]).dt.total_seconds() / 86400
    df["days_to_kev"] = df["days_to_kev_raw"].clip(lower=0)  # for survival
    df["kev_before_publish"] = df["days_to_kev_raw"] < -1     # KEV more than 1 day before publish
    rep["kev_negative_days_to_kev"] = int((df["days_to_kev_raw"] < 0).sum())
    rep["kev_before_publish_flagged"] = int(df["kev_before_publish"].sum())

    # rule 3: post-KEV update flags (CNA date is the main one)
    df["updated_after_kev"] = (df["date_updated_cna"] > df["kev_date_added"]).fillna(False)
    df["record_updated_after_kev"] = (df["date_updated_record"] > df["kev_date_added"]).fillna(False)
    pos = df["y"] == 1
    rep["positives_cna_date_missing"] = int(df.loc[pos, "date_updated_cna"].isna().sum())
    rep["positives_updated_after_kev_cna"] = int(df.loc[pos, "updated_after_kev"].sum())
    rep["positives_updated_after_kev_record"] = int(df.loc[pos, "record_updated_after_kev"].sum())

    # time columns, flags, groups
    df["pub_year"] = df["date_published"].dt.year
    df["pub_month"] = df["date_published"].dt.month
    df["id_year"] = df["cve_id"].str.extract(r"CVE-(\d{4})-")[0].astype(int)
    df["has_cna_score"] = df["cvss_base_score"].notna()
    df = add_groups(df)
    sizes = df["group_id"].value_counts()
    rep["n_rows"] = int(len(df))
    rep["n_positives"] = int(df["y"].sum())
    rep["n_groups"] = int(len(sizes))
    rep["largest_group_size"] = int(sizes.iloc[0])
    rep["groups_with_more_than_one_cve"] = int((sizes > 1).sum())
    rep["kev_kept"] = int(df["y"].sum())

    PROCESSED.mkdir(parents=True, exist_ok=True)
    df = df.drop(columns=[c for c in ["parse_error"] if c in df]).reset_index(drop=True)
    df.to_parquet(PROCESSED / "cves.parquet", index=False)
    (PROCESSED / "label_report.json").write_text(json.dumps(rep, indent=2, default=str))
    print(json.dumps(rep, indent=2, default=str))
    build_nvd()


if __name__ == "__main__":
    main()
