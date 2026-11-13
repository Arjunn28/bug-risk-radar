"""Phase 1 checks. Writes reports/tables/*.csv and data/processed/data_card.md.

Run from the repo root: python -m src.checks
"""
import json
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
PROCESSED = ROOT / "data" / "processed"
TABLES = ROOT / "reports" / "tables"
H2_YEARS = [2020, 2021, 2022, 2023]


def md(df, index=True):
    """Tiny markdown table writer (no extra packages)."""
    d = df.reset_index() if index else df
    head = "| " + " | ".join(map(str, d.columns)) + " |\n|" + "---|" * len(d.columns) + "\n"
    rows = "".join("| " + " | ".join(map(str, r)) + " |\n" for r in d.itertuples(index=False))
    return head + rows


def main():
    TABLES.mkdir(parents=True, exist_ok=True)
    df = pd.read_parquet(PROCESSED / "cves.parquet")
    nvd = pd.read_parquet(PROCESSED / "nvd_enrichment.parquet")
    rep = json.loads((PROCESSED / "label_report.json").read_text())

    # 1. rows and positives per year
    yr = df.groupby("pub_year").agg(rows=("y", "size"), positives=("y", "sum"))
    yr["positive_rate_pct"] = (100 * yr["positives"] / yr["rows"]).round(2)
    yr.index = yr.index.astype(int)
    yr.to_csv(TABLES / "rows_positives_by_year.csv")

    # 2. basic integrity
    adp_cols = [c for c in df.columns if "adp" in c.lower() or "ssvc" in c.lower() or "vulnrichment" in c.lower()]
    dup_ids = int(df["cve_id"].duplicated().sum())
    assert not adp_cols and dup_ids == 0

    # 3. groups
    sizes = df["group_id"].value_counts()
    top = df[df["group_id"].isin(sizes.index[:5])].groupby("group_id").agg(
        size=("cve_id", "size"), assigner=("assigner", "first"), vendor=("vendor", "first"),
        product=("product", "first"), day=("date_published", lambda s: s.iloc[0].date()),
        positives=("y", "sum")).sort_values("size", ascending=False)

    # 4. NIST coverage by publication year and label (ID year 2020+ only: feeds start at 2020)
    d = df[df["id_year"] >= 2020].merge(nvd, on="cve_id", how="left")
    excluded = len(df[(df["id_year"] < 2020) & (df["pub_year"] >= 2020)])
    for c in ["nvd_has_cvss", "nvd_has_cwe", "nvd_has_weakness", "nvd_has_cpe", "nvd_analyzed"]:
        d[c] = d[c].fillna(False).astype(bool)
    d["nvd_has_all"] = d[["nvd_has_cvss", "nvd_has_cwe", "nvd_has_cpe"]].all(axis=1)
    cols = ["nvd_analyzed", "nvd_has_cvss", "nvd_has_cwe", "nvd_has_weakness", "nvd_has_cpe", "nvd_has_all"]
    cov = d[d["pub_year"] >= 2020].groupby(["pub_year", "y"])[cols].mean().mul(100).round(1)
    cov.insert(0, "n", d[d["pub_year"] >= 2020].groupby(["pub_year", "y"]).size())
    cov = cov.reset_index()
    cov["pub_year"] = cov["pub_year"].astype(int)
    cov.to_csv(TABLES / "nist_coverage_by_year_label.csv", index=False)
    # H2 rule: (a) analysis status >= 95% for both labels; (b) each field within 5 points between labels
    h2_rows = []
    for y in H2_YEARS:
        g = cov[cov["pub_year"] == y].set_index("y")
        r = {"pub_year": y, "n_pos": int(g.loc[1, "n"]),
             "analyzed_min": min(g.loc[0, "nvd_analyzed"], g.loc[1, "nvd_analyzed"])}
        for f in ["nvd_has_cvss", "nvd_has_cwe", "nvd_has_cpe"]:
            r[f.replace("nvd_has_", "gap_")] = round(abs(g.loc[1, f] - g.loc[0, f]), 1)
        r["pass_a"] = r["analyzed_min"] >= 95
        r["pass_b"] = max(r["gap_cvss"], r["gap_cwe"], r["gap_cpe"]) <= 5
        r["qualifies"] = r["pass_a"] and r["pass_b"]
        h2_rows.append(r)
    h2tab = pd.DataFrame(h2_rows)
    h2tab.to_csv(TABLES / "h2_window_check.csv", index=False)
    h2_pass = dict(zip(h2tab["pub_year"], h2tab["qualifies"]))

    # 5. extra checks
    pos = df[df["y"] == 1]
    neg_days = pos[pos["days_to_kev_raw"] < 0]
    cutoff = pd.Timestamp(rep["cutoff_date"], tz="UTC")
    recent = df["date_published"] >= cutoff - pd.DateOffset(months=3)
    extra = {
        "negative days_to_kev_raw (KEV before publish)": len(neg_days),
        "  of which more than 1 day before (flag kev_before_publish)": int(pos["kev_before_publish"].sum()),
        "median days_to_kev (positives)": round(float(pos["days_to_kev"].median()), 1),
        "rows with CNA CVSS (%)": round(100 * df["has_cna_score"].mean(), 1),
        "rows with no usable vendor (%)": round(100 * df["vendor"].isna().mean(), 1),
        "positives with no usable vendor": int(df.loc[df["y"] == 1, "vendor"].isna().sum()),
        "rows with no usable vendor, published before 2017 (%)": round(100 * df.loc[df["pub_year"] < 2017, "vendor"].isna().mean(), 1),
        "rows published in last 3 months before cutoff": int(recent.sum()),
        "positives in last 3 months before cutoff": int(df.loc[recent, "y"].sum()),
    }

    card = f"""# Data card: Bug Risk Radar

Data cutoff date: **{rep['cutoff_date']}** (all sources downloaded the same day).
KEV catalog version: {rep['kev_catalog_version']}. NVD feed release: v2026.11.12-010015.

## Sources
cvelistV5 (CNA container only), CISA KEV (labels), NVD feeds 2020 to 2026 (H2 check only). EPSS is deferred to Phase 5.

## Table
`cves.parquet`: {rep['n_rows']:,} rows (one per CVE), {rep['n_positives']:,} positives. Filters: PUBLISHED, published 2010 or later, English description (language code starting with "en").
Columns with a `ref_` prefix are for the reference sensitivity run only. Columns `nvd_*` live in a separate file (`nvd_enrichment.parquet`) and are for the H2 ablation only.
No `adp` columns exist: {"confirmed" if not adp_cols else adp_cols}. Duplicate CVE IDs: {dup_ids}.

## Row attrition
- Records in cvelistV5: {rep['cvelist_files']:,}
- Dropped, not PUBLISHED (REJECTED): {rep['dropped_not_published']:,}
- Dropped, published before 2010: {rep['dropped_pre_2010_or_no_date']:,}
- Dropped, no English description: {rep['dropped_no_english_description']:,}
- Final rows: {rep['n_rows']:,}

## KEV entries
- In catalog: {rep['kev_entries']:,}
- Missing from cvelistV5: {rep['kev_missing_from_cvelist']}
- Not in PUBLISHED state: {rep['kev_not_published_state']}
- Dropped as published before 2010: {rep['kev_pre_2010']}
- Dropped for no English description: {rep['kev_no_english_description']}
- Kept as positives: {rep['kev_kept']:,}

## Rows and positives per publication year
{md(yr)}
## Near-duplicate groups
Group key: assigner + publish day + normalized vendor + normalized product. Missing vendor or product forms its own group.
Groups: {rep['n_groups']:,}. Largest group: {rep['largest_group_size']:,} CVEs. Groups with more than one CVE: {rep['groups_with_more_than_one_cve']:,}.

Five largest groups:
{md(top)}
## Rule 3: updates after KEV listing (positives)
- Updated after KEV dateAdded by CNA providerMetadata.dateUpdated: {rep['positives_updated_after_kev_cna']} of {rep['n_positives']}
- Updated after KEV dateAdded by record cveMetadata.dateUpdated: {rep['positives_updated_after_kev_record']} of {rep['n_positives']} (ADP updates inflate this)
- Positives missing the CNA date: {rep['positives_cna_date_missing']}

## NIST enrichment coverage by publication year and label (percent)
Only CVEs with an ID year of 2020 or later (the NVD feeds downloaded start at 2020). Excluded: {excluded:,} CVEs with an older ID published in 2020 or later. Coverage counts NIST-sourced entries only (source nvd@nist.gov).
{md(cov, index=False)}
Column notes: `nvd_analyzed` = NIST status Analyzed or Modified. `nvd_has_cwe` = NIST-sourced real CWE id. `nvd_has_weakness` = any NIST-sourced weakness entry (includes NVD-CWE-Other and noinfo). `nvd_has_all` = CVSS, CWE and CPE together.
H2 window years (2020 to 2023) qualifying under the decided rule (see table below): {h2_pass}
Rule: (a) analysis status at least 95 percent for both labels; (b) CVSS, CWE and CPE coverage each within 5 points between exploited and non-exploited. Gaps are in percentage points.
{md(h2tab, index=False)}
**Warning:** `nvd_vuln_status` separates the labels (positives are Analyzed, negatives are mostly Modified). Never use it as a feature.

## Other checks
{chr(10).join(f"- {k}: {v}" for k, v in extra.items())}

## Known limits
- 0 means not known exploited, not never exploited.
- cvelistV5 is a current snapshot, so descriptions and CNA fields may have been edited after publication.
- NIST fields in today's NVD feed may have been updated after a CVE was exploited.
- H3 Cox model: the vendor-history covariate (log of the vendor's KEV entries in the prior 365 days) violates the proportional hazards assumption (scaled Schoenfeld test p below 0.001 in both the 2022 onward fit and the 2022 to 2024 check). Its hazard ratio (1.14 per unit) is an average over time, not a constant effect. Local attack vector (p = 0.029) and high attack complexity (p = 0.014) also show mild non-proportionality. The log-rank test and Kaplan-Meier curves do not depend on this assumption.
"""
    (PROCESSED / "data_card.md").write_text(card)
    print(card)


if __name__ == "__main__":
    main()
