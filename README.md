# Bug Risk Radar

Predicting which software bugs attackers will exploit, on day one.

Course project for Machine Learning (UT Austin, Fall 2026)
- Arjun Abbimutt Nagendra Kumar.

## Problem

Using only information available on the day a software vulnerability (CVE) is published, mainly its text description and vendor metadata, predict whether attackers will exploit it in the wild. Then measure how much predictive power is lost now that NIST no longer enriches most new vulnerabilities.

- About 48,000 CVEs were published in 2025. Only about 0.5% are ever confirmed exploited.
- Teams have long ranked bugs by CVSS severity, which measures potential impact and not likelihood of attack.
- On April 15, 2026 NIST moved the National Vulnerability Database to risk-based triage, so most new CVEs lack NIST CVSS, CWE and CPE data.

Labels come from the CISA Known Exploited Vulnerabilities (KEV) catalog. A label of 0 means "not known exploited" and not "never exploited."

## Results in brief

Test set: 145,022 CVEs published 2025 to 2026 (414 exploited), scored once with models frozen in `config/final_config.json`.

| Hypothesis | Verdict |
|---|---|
| H1: a day-one model beats CVSS ranking on PR-AUC | **Holds.** Ridge minus CVSS ranking is +0.032 PR-AUC (95% CI +0.021 to +0.050). |
| H2: NIST fields add nothing to the day-one model | **Rejected as pre-registered.** On 2021, the only year that passed the coverage rule, they add +0.021 (CI +0.003 to +0.052), mostly from CVSS. |
| H3: text and vendor features predict time to KEV listing | **Supported for vendor history and attack vector**, not for the CNA score or the keyword flags. |

Test PR-AUC: ridge 0.046, lasso 0.038, XGBoost 0.016, CVSS ranking 0.014, EPSS 0.058 (uses post-publication information), random 0.003. Full tables are in `reports/tables/` and `notebooks/04_final_test.ipynb`. The decision log in `CLAUDE.md` section 14 records every choice, including the leaks found and fixed along the way.

## Data sources

| Source | Role |
|---|---|
| [CVE List (cvelistV5)](https://github.com/CVEProject/cvelistV5) | Features (CNA container only) |
| [CISA KEV](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) | Labels and listing dates |
| [NVD feeds](https://github.com/fkie-cad/nvd-json-data-feeds) | Only for the H2 ablation and the NIST coverage check |
| [EPSS (FIRST)](https://www.first.org/epss/data_stats) | Benchmark only, never a feature |

All sources are downloaded on the same day, the data cutoff (2026-11-12). Raw data is not committed. `data/processed/sample_cves.parquet` (5,000 rows: all 512 exploited CVEs from 2021 to 2023 plus 4,488 random others) is a small sample for inspection.

## Leakage rules

- The `adp` containers (including CISA Vulnrichment SSVC) are never used.
- NIST fields and NIST field missingness are never features in the main model.
- Reference links are excluded from the main model and appear only in a labeled sensitivity run.
- Sentences that declare exploitation ("exploited in the wild", "aware of a report") are removed from the text, and the sensitivity run keeps them.
- Vendor history uses only trailing 365-day windows that end before each CVE's publish day.
- No year column is a feature. EPSS is a comparison only.
- Splits are expanding-window by year. The 2025 to 2026 test set was scored exactly once.

## Setup

Requires Python 3.11 or newer. The environment was built with Python 3.14.7 on an Apple Silicon Mac.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

XGBoost needs the OpenMP library on a Mac:

```bash
brew install libomp
```

Register a Jupyter kernel that lives inside `.venv` (the notebooks expect the name `bug-risk-radar`):

```bash
python -m ipykernel install --prefix .venv --name bug-risk-radar --display-name "Bug Risk Radar (.venv)"
```

Check the setup with the leakage tests:

```bash
python -m pytest
```

## Run end to end, in order

Run every command from the repo root. Times are from an Apple Silicon Mac with 16 GB of RAM.

**1. Data (about 15 minutes, 4 GB on disk)**

```bash
python -m src.download          # cvelistV5, KEV, NVD 2020 to 2026. Writes the cutoff date once and refuses to run twice.
python -m src.parse_cves        # JSON to one table, CNA container only (under a minute)
python -m src.label             # KEV labels, filters, near-duplicate groups, NVD enrichment table
python -m src.checks            # integrity checks and data/processed/data_card.md
python -m src.embed             # sentence embeddings, about 25 minutes on the Mac GPU
python -m src.embed --masked    # re-encode only the rows whose text the hindsight mask changes
```

**2. Exploration and baselines**

```bash
jupyter nbconvert --to notebook --execute --inplace notebooks/01_eda.ipynb
jupyter nbconvert --to notebook --execute --inplace notebooks/02_baselines.ipynb
```

**3. Core models.** Build the fold caches, then run each model as its own process (see the OpenMP note below).

```bash
python -m src.run_core --prepare
for m in naive_bayes lasso ridge random_forest xgboost; do python -m src.run_core --model $m; done
OMP_NUM_THREADS=1 python -m src.run_core --model mlp
python -m src.run_core --edge random_forest
python -m src.run_core --edge xgboost
python -m src.run_core --summary
python -m src.leak_check
python -m src.finalize --finalists lasso ridge xgboost    # calibration check and config/final_config.json
jupyter nbconvert --to notebook --execute --inplace notebooks/03_models.ipynb
```

**4. Phase 5 data, on the cutoff day (EPSS daily files are 1.3 GB)**

```bash
python -m src.download phase5
```

**5. Final test. This touches 2025 to 2026 once.** The script refuses to run if `config/final_config.json` says `test_set_touched: true` (it does in this repo, and the scores are saved in `reports/test_scores/`). To repeat it from scratch, a person must reset that flag on purpose.

```bash
python -m src.final_test
```

**6. Analyses. These read the saved scores and never refit the main models.**

```bash
for step in epss metrics h2 h2_fields sensitivity sensitivity_extra interpret lasso_chart epss_compare xgb_diagnosis survival; do
  python -m src.phase5 $step
done
jupyter nbconvert --to notebook --execute --inplace notebooks/04_final_test.ipynb
jupyter nbconvert --to notebook --execute --inplace notebooks/05_survival.ipynb
```

**7. NVD change history for the H2 robustness check (optional, secondary).** Put a free NVD API key in a file named `.env` in the repo root as `NVD_API_KEY=...`. The file is git-ignored and the key is never printed.

```bash
python -m src.nvd_history stage_a        # 215 exploited 2021 CVEs, about 4 minutes
python -m src.nvd_history stage_b_fetch  # every NIST change from 2021-01-01 to 2022-01-08, under a minute
python -m src.nvd_history stage_b        # NIST fields as they stood 7 days after publication, then the H2 rerun
python -m src.phase5 budget_chart
python -m src.phase5 edited_chart
```

## OpenMP note

Running the random forest, XGBoost and the PyTorch MLP in one Python process caused the MLP to hang once (0 percent CPU and no result), probably because two OpenMP runtimes were loaded together. The fix is in the commands above:

- each model runs as its own process;
- the MLP runs with `OMP_NUM_THREADS=1`, and `torch.set_num_threads(1)` limits its CPU work while training stays on the GPU (MPS);
- `xgboost` and `torch` are imported only inside their own runners, and a test checks that importing the model code loads neither.

## Repo layout

```
CLAUDE.md          project handoff, status and the decision log (section 14)
config/            final_config.json, the frozen settings and test scoring record
src/               download, parse_cves, label, checks, features, embed, cv, models, evaluate,
                   run_core, finalize, leak_check, final_test, phase5
tests/             leakage tests (python -m pytest)
notebooks/         01_eda, 02_baselines, 03_models, 04_final_test, 05_survival
data/raw/          downloads (not committed)
data/interim/      caches and tuning results (not committed)
data/processed/    cves.parquet (not committed), data_card.md, sample_cves.parquet
reports/figures/   charts (slide_* files are slide candidates, see SLIDE_CANDIDATES.md)
reports/tables/    results tables
reports/test_scores/  saved test scores and EPSS matches
```

Random seed is 42 everywhere.

## Status

Phases 0 to 5 are complete and Phase 6 (packaging) is in progress. The final report and the optional app (Phase 7) are not built yet.
