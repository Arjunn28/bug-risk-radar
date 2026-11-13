# Data card: Bug Risk Radar

Data cutoff date: **2026-11-12** (all sources downloaded the same day).
KEV catalog version: 2026.11.10. NVD feed release: v2026.11.12-010015.

## Sources
cvelistV5 (CNA container only), CISA KEV (labels), NVD feeds 2020 to 2026 (H2 check only). EPSS is deferred to Phase 5.

## Table
`cves.parquet`: 365,933 rows (one per CVE), 1,751 positives. Filters: PUBLISHED, published 2010 or later, English description (language code starting with "en").
Columns with a `ref_` prefix are for the reference sensitivity run only. Columns `nvd_*` live in a separate file (`nvd_enrichment.parquet`) and are for the H2 ablation only.
No `adp` columns exist: confirmed. Duplicate CVE IDs: 0.

## Row attrition
- Records in cvelistV5: 424,919
- Dropped, not PUBLISHED (REJECTED): 19,170
- Dropped, published before 2010: 39,816
- Dropped, no English description: 0
- Final rows: 365,933

## KEV entries
- In catalog: 1,779
- Missing from cvelistV5: 0
- Not in PUBLISHED state: 0
- Dropped as published before 2010: 28
- Dropped for no English description: 0
- Kept as positives: 1,751

## Rows and positives per publication year
| pub_year | rows | positives | positive_rate_pct |
|---|---|---|---|
| 2010 | 4639 | 23 | 0.5 |
| 2011 | 4150 | 9 | 0.22 |
| 2012 | 5288 | 22 | 0.42 |
| 2013 | 5187 | 35 | 0.67 |
| 2014 | 7928 | 34 | 0.43 |
| 2015 | 6494 | 47 | 0.72 |
| 2016 | 6457 | 54 | 0.84 |
| 2017 | 14642 | 89 | 0.61 |
| 2018 | 16510 | 76 | 0.46 |
| 2019 | 17308 | 129 | 0.75 |
| 2020 | 18363 | 146 | 0.8 |
| 2021 | 20177 | 215 | 1.07 |
| 2022 | 24997 | 131 | 0.52 |
| 2023 | 28847 | 166 | 0.58 |
| 2024 | 39924 | 161 | 0.4 |
| 2025 | 48150 | 197 | 0.41 |
| 2026 | 96872 | 217 | 0.22 |

## Near-duplicate groups
Group key: assigner + publish day + normalized vendor + normalized product. Missing vendor or product forms its own group.
Groups: 234,983. Largest group: 844 CVEs. Groups with more than one CVE: 27,346.

Five largest groups:
| group_id | size | assigner | vendor | product | day | positives |
|---|---|---|---|---|---|---|
| 226887 | 844 | Linux | linux | linux | 2026-08-15 | 0 |
| 199763 | 731 | microsoft | microsoft | windows 10 version 1607 | 2026-10-13 | 0 |
| 111724 | 706 | Linux | linux | linux | 2025-02-26 | 0 |
| 232823 | 598 | Linux | linux | linux | 2026-09-17 | 0 |
| 221996 | 542 | microsoft | microsoft | windows 10 version 1607 | 2026-09-08 | 1 |

## Rule 3: updates after KEV listing (positives)
- Updated after KEV dateAdded by CNA providerMetadata.dateUpdated: 639 of 1751
- Updated after KEV dateAdded by record cveMetadata.dateUpdated: 1751 of 1751 (ADP updates inflate this)
- Positives missing the CNA date: 0

## NIST enrichment coverage by publication year and label (percent)
Only CVEs with an ID year of 2020 or later (the NVD feeds downloaded start at 2020). Excluded: 6,837 CVEs with an older ID published in 2020 or later. Coverage counts NIST-sourced entries only (source nvd@nist.gov).
| pub_year | y | n | nvd_analyzed | nvd_has_cvss | nvd_has_cwe | nvd_has_weakness | nvd_has_cpe | nvd_has_all |
|---|---|---|---|---|---|---|---|---|
| 2020 | 0 | 14151 | 100.0 | 100.0 | 73.4 | 97.2 | 100.0 | 73.4 |
| 2020 | 1 | 136 | 100.0 | 100.0 | 83.1 | 100.0 | 100.0 | 83.1 |
| 2021 | 0 | 19647 | 100.0 | 100.0 | 70.6 | 88.3 | 100.0 | 70.6 |
| 2021 | 1 | 215 | 100.0 | 100.0 | 71.6 | 98.1 | 100.0 | 71.6 |
| 2022 | 0 | 24515 | 100.0 | 97.1 | 68.8 | 86.0 | 100.0 | 68.2 |
| 2022 | 1 | 130 | 100.0 | 90.0 | 82.3 | 99.2 | 100.0 | 76.2 |
| 2023 | 0 | 28147 | 100.0 | 92.8 | 54.8 | 72.3 | 100.0 | 53.8 |
| 2023 | 1 | 165 | 100.0 | 84.2 | 68.5 | 92.7 | 100.0 | 62.4 |
| 2024 | 0 | 39557 | 80.4 | 58.2 | 33.8 | 48.2 | 80.5 | 30.1 |
| 2024 | 1 | 161 | 100.0 | 75.2 | 55.3 | 82.0 | 100.0 | 51.6 |
| 2025 | 0 | 47604 | 62.7 | 34.8 | 16.0 | 22.1 | 62.7 | 13.7 |
| 2025 | 1 | 197 | 100.0 | 49.2 | 19.3 | 31.0 | 100.0 | 16.2 |
| 2026 | 0 | 95651 | 43.1 | 14.8 | 4.2 | 6.4 | 43.3 | 2.7 |
| 2026 | 1 | 217 | 99.1 | 31.3 | 6.5 | 7.4 | 99.1 | 6.0 |

Column notes: `nvd_analyzed` = NIST status Analyzed or Modified. `nvd_has_cwe` = NIST-sourced real CWE id. `nvd_has_weakness` = any NIST-sourced weakness entry (includes NVD-CWE-Other and noinfo). `nvd_has_all` = CVSS, CWE and CPE together.
H2 window years (2020 to 2023) qualifying under the decided rule (see table below): {2020: False, 2021: True, 2022: False, 2023: False}
Rule: (a) analysis status at least 95 percent for both labels; (b) CVSS, CWE and CPE coverage each within 5 points between exploited and non-exploited. Gaps are in percentage points.
| pub_year | n_pos | analyzed_min | gap_cvss | gap_cwe | gap_cpe | pass_a | pass_b | qualifies |
|---|---|---|---|---|---|---|---|---|
| 2020 | 136 | 100.0 | 0.0 | 9.7 | 0.0 | True | False | False |
| 2021 | 215 | 100.0 | 0.0 | 1.0 | 0.0 | True | True | True |
| 2022 | 130 | 100.0 | 7.1 | 13.5 | 0.0 | True | False | False |
| 2023 | 165 | 100.0 | 8.6 | 13.7 | 0.0 | True | False | False |

**Warning:** `nvd_vuln_status` separates the labels (positives are Analyzed, negatives are mostly Modified). Never use it as a feature.

## Other checks
- negative days_to_kev_raw (KEV before publish): 223
-   of which more than 1 day before (flag kev_before_publish): 57
- median days_to_kev (positives): 207.3
- rows with CNA CVSS (%): 51.2
- rows with no usable vendor (%): 35.3
- positives with no usable vendor: 599
- rows with no usable vendor, published before 2017 (%): 99.4
- rows published in last 3 months before cutoff: 47616
- positives in last 3 months before cutoff: 76

## Known limits
- 0 means not known exploited, not never exploited.
- cvelistV5 is a current snapshot, so descriptions and CNA fields may have been edited after publication.
- NIST fields in today's NVD feed may have been updated after a CVE was exploited.
- H3 Cox model: the vendor-history covariate (log of the vendor's KEV entries in the prior 365 days) violates the proportional hazards assumption (scaled Schoenfeld test p below 0.001 in both the 2022 onward fit and the 2022 to 2024 check). Its hazard ratio (1.14 per unit) is an average over time, not a constant effect. Local attack vector (p = 0.029) and high attack complexity (p = 0.014) also show mild non-proportionality. The log-rank test and Kaplan-Meier curves do not depend on this assumption.
