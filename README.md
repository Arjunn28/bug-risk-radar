# Bug Risk Radar

Predicting which software bugs attackers will exploit, on day one.

Course project for INF 397 Introduction to Machine Learning (UT Austin, Fall 2026). Individual project by Arjun Abbimutt Nagendra Kumar.

## Problem

Using only information available on the day a software vulnerability (CVE) is published, mainly its text description and vendor metadata, predict whether attackers will exploit it in the wild. Then measure how much predictive power is lost now that NIST no longer enriches most new vulnerabilities.

Why it matters:

- About 48,000 CVEs were published in 2025. Only about 0.5% are ever confirmed exploited.
- Teams have long ranked bugs by CVSS severity, which measures potential impact and not likelihood of attack.
- On April 15, 2026 NIST moved the National Vulnerability Database to risk-based triage. Roughly 80% of new CVEs no longer get a NIST CVSS score, weakness type (CWE) or product list (CPE).
- Teams need a day-one triage signal that works with only the description, vendor and product.

Labels come from the CISA Known Exploited Vulnerabilities (KEV) catalog. A label of 0 means "not known exploited" and not "never exploited."

## Hypotheses

1. H1: A model using only day-one CNA information beats ranking by CVSS severity on PR-AUC for CVEs published 2025 to 2026.
2. H2: Adding NIST-enriched fields does not significantly improve that model. Tested on the 2020 to 2023 validation years with a paired bootstrap.
3. H3: Among exploited CVEs, text and vendor features predict the time from publication to KEV listing.

## Data sources

| Source | Role |
| --- | --- |
| [CVE List (cvelistV5)](https://github.com/CVEProject/cvelistV5) | Features (CNA container only) |
| [CISA KEV](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) | Labels and listing dates |
| [EPSS (FIRST)](https://www.first.org/epss/data_stats) | Benchmark only, never a feature |
| [NVD feeds](https://github.com/fkie-cad/nvd-json-data-feeds) | Only for the H2 ablation |

All sources are downloaded on the same day (the data cutoff) and joined on CVE ID.

## Leakage rules

- The `adp` containers (including CISA Vulnrichment SSVC) are never used.
- NIST fields and NIST field missingness are never features in the main model.
- Reference links are excluded from the main model and appear only in a labeled sensitivity run.
- Vendor history uses only KEV entries added before the CVE publish date.
- EPSS is a comparison only.
- Splits are expanding-window by year, with near-duplicate CVEs grouped so a group never spans train and validation.

## Setup

Requires Python 3.11 or newer. The environment was built with Python 3.14.7.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

To run the notebooks with this environment, register a kernel (it lives inside `.venv`):

```bash
python -m ipykernel install --prefix .venv --name bug-risk-radar --display-name "Bug Risk Radar (.venv)"
```

On a Mac, XGBoost also needs the OpenMP library:

```bash
brew install libomp
```

## Repo layout

```
CLAUDE.md      project handoff and decision log
src/           pipeline code (download, parse, label, features, embed, cv, models, evaluate, survival)
notebooks/     EDA, baselines, models, final test, survival
data/raw/      downloads (not committed)
data/interim/  intermediate files (not committed)
data/processed/ cves.parquet, data card, splits
reports/       figures and tables
app/           Streamlit app (optional, Phase 7)
```

Random seed is 42 everywhere.

## Status

Phases 0 to 5 complete. Test set (2025 to 2026) scored once; H1 holds, H2 rejected as pre-registered. Next: Phase 6 (report and packaging).

Run the leakage tests with `python -m pytest`.
