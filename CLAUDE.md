# Bug Risk Radar: Project Handoff

Bug Risk Radar: Predicting Which Software Bugs Attackers Will Exploit, on Day One

This file is the single source of truth for the project. Read it fully before doing any work.

## 1. Context

- Student: Arjun Abbimutt Nagendra Kumar (EID aa229243), MSIS, UT Austin School of Information.
- Course: Introduction to Machine Learning (INF 397, Prof. Varun Rai), Fall 2026. ISLP textbook.
- Individual project. Topic confirmed by the professor. No proposal needed.
- Repo name: `bug-risk-radar` (Arjun creates it on GitHub).

### Working style (follow always)

- Explain each step in simple, plain words before writing code. Give a one-line interpretation after each output.
- Keep code comments short. Prefer readable code over clever code.
- No em dashes and no Oxford commas in any written output (docs, README, comments, slides).
- Ask before any step that deviates from this file.
- Git: commits carry only Arjun's name and email. Do NOT add `Co-Authored-By: Claude` or any AI attribution lines to commit messages or PR descriptions.

### Collaboration protocol

- Claude Code implements. Design decisions are made by Arjun (with Claude chat as a sounding board) and then recorded here.
- At the end of every phase, Claude Code:
  1. Ticks the phase checklist in section 7.
  2. Updates section 13 (Current status) with what was done, key numbers and open issues.
  3. Adds any new decision to section 14 (Decision log) with a one-line reason.
  4. Commits with a clear message, for example `phase1: parse cvelistV5 to parquet`.
- If a result looks surprising (for example PR-AUC far above prior work), stop and flag it as possible leakage before moving on.

### Git setup (run once in the repo)

```
git config user.name "Arjun Abbimutt Nagendra Kumar"
git config user.email "aa.arjun007@gmail.com"
```

## 2. Problem statement

Using only information available on the day a software vulnerability (CVE) is published, mainly its text description and vendor metadata, predict whether attackers will exploit it in the wild, and measure how much predictive power is lost now that NIST no longer enriches most new vulnerabilities.

One-line version (submitted to the TA): Predicting real-world exploitation of software vulnerabilities (CVEs) from day-one text descriptions and vendor metadata, using CISA's Known Exploited Vulnerabilities catalog as labels and testing whether the model still performs well without NIST's added severity data.

### Why it matters

- About 48,000 CVEs were published in 2025, up 20.6% on 2024. Only about 0.5% are ever confirmed exploited.
- Teams historically prioritized by CVSS severity, which measures potential impact, not likelihood of attack.
- On April 15, 2026, NIST moved the National Vulnerability Database (NVD) to risk-based triage. Roughly 80% of new CVEs no longer get NIST's CVSS score, weakness type (CWE) or affected-product list (CPE). About 29,000 backlogged CVEs were moved to "Not Scheduled."
- Most new bugs now arrive with only a description, vendor, product and sometimes the reporting organization's (CNA's) own score. Teams need a day-one triage signal.

### Key terms

- CVE: a published vulnerability record, for example CVE-2021-44228.
- CNA: the organization that assigns the ID and writes the description (Microsoft, GitHub and others).
- Exploited in the wild: attackers used the bug in real attacks. Label source: CISA KEV.
- Enrichment: NIST adding CVSS, CWE and CPE after publication.

### Problem type

Primarily prediction (binary classification: exploited vs not), with an inference component (which inputs carry signal and how much NIST data adds). Secondary survival analysis: how fast exploited bugs get exploited.

### Hypotheses

1. H1 (prediction): A model using only day-one CNA information beats ranking by CVSS severity at identifying exploited CVEs, measured by PR-AUC on CVEs published 2025 to 2026.
2. H2 (inference): Adding NIST-enriched fields (NIST CVSS, CWE, CPE) does not significantly improve that model. Test with a stratified paired bootstrap of the PR-AUC difference. H2 holds if the 95% CI includes zero. H2 is tested only in the H2 window defined below, not on the 2025 to 2026 test set.
3. H3 (secondary, survival): Among exploited CVEs, text and vendor features predict time from publication to KEV listing.

### H2 window (why not the test set)

- Since the NVD backlog began in early 2024, and fully since the April 2026 triage change, NIST enriches KEV and high-priority CVEs first. In 2024 to 2026 data, simply having NIST fields partly reveals the label.
- So H2 is run on years where NIST enriched nearly all CVEs regardless of exploitation: the CV validation years 2020 to 2023 (pooled across folds).
- Confirm the window with data: NIST enrichment coverage must be above 95% for both exploited and non-exploited CVEs in every year used. Drop any year that fails and record it in section 14.
- Never use "has NIST data" or NIST field missingness as a feature.
- Limitation to state: NIST fields in today's NVD feed may have been updated after a CVE was exploited.

### Examples for slides

- Log4Shell (CVE-2021-44228): CVSS 10.0, mass exploited.
- MOVEit Transfer (CVE-2023-34362): SQL injection, ransomware campaign.
- Heartbleed (CVE-2014-0160): rated "high," not "critical," yet widely exploited.
- Contrast: a typical admin-only crash in a small plugin that no one attacks.

## 3. Data

Four free sources joined on CVE ID. Expect roughly 250,000+ CVEs (2010 to 2026) with about 1,700 exploited labels (about 0.5% positive).

| Source | What it gives | Role | Link |
| --- | --- | --- | --- |
| CVE List (cvelistV5) | Every CVE in JSON 5: ID, description, vendor, product, versions, dates, references, CNA CVSS and CWE when given | Features | https://github.com/CVEProject/cvelistV5 (zip: https://github.com/CVEProject/cvelistV5/archive/refs/heads/main.zip) |
| CISA KEV | ~1,700 exploited CVEs with dateAdded, vendor, product, ransomware flag | Label y = 1; dateAdded for survival | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json (repo: https://github.com/cisagov/kev-data) |
| EPSS (FIRST) | Daily 30-day exploitation probability per CVE | Benchmark only | https://www.first.org/epss/data_stats (API: https://api.first.org/data/v1/epss, history: https://epss.cyentia.com/) |
| NVD feeds | NIST-added CVSS, CWE, CPE | Only for the H2 ablation | https://github.com/fkie-cad/nvd-json-data-feeds (API: https://services.nvd.nist.gov/rest/json/cves/2.0) |
| Other KEV catalogs (optional) | Exploited lists from CIRCL, ENISA, Shadowserver | Label robustness check | https://vulnerability.circl.lu/kev-catalogs |

- Unit of analysis: one row per CVE. Keep state PUBLISHED, drop REJECTED. Filter to 2010 onward with an English description.
- Label: y = 1 if the CVE ID is in CISA KEV, else 0. Note: 0 means "not known exploited," not "never exploited."

### Data cutoff

- The data cutoff is the date all sources are downloaded in Phase 1. Download all sources on the same day.
- Record the cutoff date in section 13 and in `data/processed/data_card.md`.
- The cutoff is the right-censoring date for survival (H3) and the anchor for the "last 3 months" label-maturity check.
- Do not re-download mid-project. If a refresh is ever needed, log it in section 14 and rerun everything.

### Day-one features (CNA container only)

- Description text (English).
- Vendor, product, count of affected products and versions.
- CNA CVSS (base score and vector parts such as attack vector, privileges required, user interaction) when present, plus a has-CNA-score flag.
- CNA CWE when present.
- Publish date, year, month; assigner organization (CNA name).
- Engineered flags: "remote," "unauthenticated," "arbitrary code," "VPN," "firewall," "gateway"; description length.
- Vendor history: count of the vendor's KEV entries added BEFORE this CVE's publish date.
- Not in the main model: reference count and reference tags (see leakage rule 6). Used only in a sensitivity run.

### Leakage rules (non-negotiable)

1. Never use the `adp` containers. The "CISA ADP Vulnrichment" container has an SSVC `Exploitation` field (`active`, `poc`, `none`), which is the answer key.
2. Never use NIST NVD fields in the main model. NIST now enriches KEV entries within about one business day, so having NIST data partly reveals the label.
3. Record `datePublished` and `dateUpdated`. Flag records updated after their KEV dateAdded and run a sensitivity check without them.
4. Vendor-history features use only KEV entries added before the CVE's publish date.
5. EPSS is a comparison only, never a feature. Use the earliest available EPSS score after publication and state that EPSS uses post-publication signals.
6. References are excluded from the main model. cvelistV5 is a current snapshot, not a day-one snapshot, and references (exploit links, KEV links, "exploit" tags) are often added after exploitation. Reference features appear only in a clearly labeled sensitivity run.
7. Never use NIST field presence or missingness as a feature (see H2 window).

### Data quirks

- Older records may differ in structure. Parse defensively.
- Normalize vendor names (lowercase, strip punctuation).
- Many records lack CNA CVSS. Keep as missing plus a flag. Do not impute silently.
- Near-duplicate batches must be grouped in CV (rule below).

### Near-duplicate grouping rule

- Group key: assigner (CNA) + publish date (day) + normalized vendor + normalized product.
- All CVEs sharing a group key form one group. A group never spans train and validation.
- Missing vendor or product: the CVE forms its own group.
- Report the number of groups and the largest group size in the data card.

## 4. ISLP concept map

Core path (must do): Ch 2, 4, 5, 6, 8, 10, 12, 13. Extension path (if time allows): Ch 3, 7, 9, 11. Confirm chapters against the syllabus.

| ISLP chapter | Concept | Where applied |
| --- | --- | --- |
| 2 Statistical learning | Prediction vs inference, bias-variance | Framing; learning curves |
| 3 Linear regression | Interactions, hierarchical principle | Linear probability baseline with attack vector x privileges required interaction |
| 4 Classification | Logistic, LDA, QDA, Naive Bayes, KNN, confusion matrix, ROC, thresholds | Logistic baseline; multinomial Naive Bayes on word counts; LDA on PCA components; KNN on embeddings; threshold for a fixed weekly fix budget |
| 5 Resampling | Cross-validation, bootstrap | Expanding-window time CV; stratified paired bootstrap for CIs and H2 |
| 6 Regularization | Ridge, lasso, PCR | Lasso logistic on TF-IDF (word selection); ridge comparison; PCA on embeddings feeding logistic |
| 7 Beyond linearity | Splines, GAMs | GAM on description length, product count, vendor history |
| 8 Trees | Tree, bagging, random forest, boosting, importance | Pruned tree as rule set; random forest; XGBoost as main nonlinear model; permutation importance and SHAP |
| 9 SVM | Linear SVM | Linear SVM on TF-IDF with Platt calibration |
| 10 Deep learning | Neural networks, document classification, embeddings | MLP on sentence embeddings (transfer learning) |
| 11 Survival | Censoring, Kaplan-Meier, log-rank, Cox | Time to KEV listing (H3); non-exploited CVEs right-censored at data cutoff |
| 12 Unsupervised | PCA, K-means, hierarchical clustering | PCA plot of embeddings; K-means clusters with exploit rate; vendor dendrogram |
| 13 Multiple testing | FWER, Benjamini-Hochberg | Word and vendor association tests at FDR 0.05 |

## 5. Models

Core:
1. Lasso logistic regression on TF-IDF plus structured features (main explainable model).
2. Multinomial Naive Bayes (text baseline).
3. Random forest.
4. XGBoost (likely best performer; explain with SHAP).
5. MLP on sentence embeddings plus structured features (deep learning, transfer learning).

Extensions:
6. Linear SVM (calibrated).
7. KNN on embeddings (also powers "similar past bugs" in the app).
8. Pruned decision tree (readable rules).
9. GAM.
10. Cox proportional hazards (H3).

Baselines to beat: random ranking; CVSS severity ranking (CNA score where present). Reference: EPSS (with timing caveat).

Recommended embedding model: `all-MiniLM-L6-v2` (fast on CPU).

### Scope tiers

- Tier 1 (must ship): Phases 0 to 3, core models 1 to 5, final test with H1 and H2, bootstrap CIs, SHAP and lasso words.
- Tier 2 (after the Tier 1 results table exists): extension models 6 to 10, H3 survival, label-robustness check with other KEV catalogs.
- Tier 3 (only after the final report is submitted): Phase 7 app.
- Do not start a Tier 2 item until every Tier 1 item is done.

## 6. Evaluation design

### Splits (never random k-fold)

| Fold | Train | Validate |
| --- | --- | --- |
| CV 1 | 2010 to 2019 | 2020 |
| CV 2 | 2010 to 2020 | 2021 |
| CV 3 | 2010 to 2021 | 2022 |
| CV 4 | 2010 to 2022 | 2023 |
| CV 5 | 2010 to 2023 | 2024 |
| Final | 2010 to 2024 | 2025 to 2026 (locked test, touched once) |

- Group near-duplicate CVEs (section 3 rule) so a group never spans train and validation.
- Label maturity: recent CVEs have had less time to be exploited. Report results with and without the last 3 months before the data cutoff.

### Metrics

- Primary: PR-AUC (average precision). Random baseline is about 0.005.
- Secondary: ROC-AUC; precision and recall at top-k (k = 100 per month); confusion matrix at chosen threshold; Brier score and calibration curve.
- Never headline accuracy (always-predict-0 scores about 99.5%).

### Imbalance

Class weights (`class_weight='balanced'`, XGBoost `scale_pos_weight` near 200). No SMOTE on text. No duplicating positives.

### Bootstrap protocol

- 1,000 resamples of the test set, resampling positives and negatives separately.
- 95% percentile CIs for PR-AUC and precision at top-k.
- Paired bootstrap for model comparisons and H2 (difference on the same resample).

### Multiple testing

Per-term association tests (Fisher's exact or chi-square) with Benjamini-Hochberg at FDR 0.05.

### Interpretability

Lasso coefficients, permutation importance, SHAP for XGBoost, pruned tree rules.

## 7. Phases of work

Finish each phase's checklist before starting the next. Phases 0 to 5 produce the in-class presentation. Follow the scope tiers in section 5.

### Phase 0: Setup
- [x] Create a fresh `.venv` inside the repo with Python 3.11+ (do not reuse `~/ml`)
- [x] Install pandas, pyarrow, numpy, scikit-learn, xgboost, lifelines, statsmodels, pygam, sentence-transformers, torch, shap, matplotlib, jupyterlab; pin versions in `requirements.txt`
- [x] Run the git setup commands in section 1
- [x] Repo structure (section 8) and `.gitignore` for `.venv/`, `data/raw/`, `data/interim/` and large files
- [x] README with problem statement and data sources
Output: working environment and pipeline skeleton.

### Phase 1: Data acquisition and labeling
- [x] Download all sources on the same day; record the data cutoff date
- [x] Parse every cvelistV5 JSON into one Parquet table, CNA container only
- [x] Download KEV JSON; EPSS for needed dates; NVD feeds (for H2 only)
- [x] Join on CVE ID; create `y`, `kev_date_added`, `days_to_kev`
- [x] Filter: PUBLISHED, 2010 onward, English description
- [x] Build near-duplicate group IDs (section 3 rule)
- [x] Checks: rows and positives per year, duplicate IDs, confirm no `adp` columns, NIST coverage by year and label (for the H2 window)
Output: `data/processed/cves.parquet` and a one-page `data/processed/data_card.md`.

### Phase 2: Exploratory analysis (Ch 2, 12, 13)
- [ ] Positive rate by year, vendor, CWE, CNA; CVSS distribution exploited vs not
- [ ] Word association tests with Benjamini-Hochberg
- [ ] Embeddings; PCA 2D plot by label; K-means clusters with exploit rate; vendor dendrogram
- [ ] Kaplan-Meier curve of time to exploitation
Output: EDA notebook and 4 to 6 candidate slide charts.

### Phase 3: Features and baselines (Ch 3, 4)
- [ ] Feature pipeline: TF-IDF (unigrams and bigrams, min_df 5), structured CNA fields, engineered flags, past-only vendor history (no references)
- [ ] Baselines: random, CVSS ranking, logistic on structured features, linear probability model with interaction
- [ ] Expanding-window grouped CV harness and metric functions
Output: `src/features.py`, `src/evaluate.py`, baseline results table.

### Phase 4: Model suite (Ch 4, 6, 7, 8, 9, 10)
- [ ] Lasso and ridge logistic; tune C by CV
- [ ] Naive Bayes; LDA on PCA components; KNN on embeddings
- [ ] Linear SVM with calibration
- [ ] Pruned tree; random forest; XGBoost (tune depth, learning rate, n_estimators)
- [ ] GAM (extension)
- [ ] MLP on embeddings plus structured features with early stopping
Output: CV results table; best 2 to 3 models chosen for the test set.

### Phase 5: Final test, inference and hypotheses (Ch 5, 11, 13)
- [ ] Retrain chosen models on 2010 to 2024; score 2025 to 2026 once
- [ ] Bootstrap CIs; paired bootstrap for H1
- [ ] H2 ablation on the H2 window (section 2), paired bootstrap
- [ ] EPSS comparison with timing caveat
- [ ] Cox model for H3; log-rank test across attack vectors
- [ ] SHAP summary, top lasso words, tree rules
- [ ] Sensitivity checks: label maturity, post-KEV updates, reference features added back
Output: results tables and final charts in `reports/`.

### Phase 6: Final report and packaging
- [ ] Clean notebooks; reproducible run order; README with how to run
- [ ] Export all slide charts to `reports/figures/`
- [ ] Processed data sample plus download scripts for submission
Output: repo tagged `v1.0`.

### Phase 7: Bug Risk Radar app (optional, Tier 3)
- [ ] Streamlit app per section 9; deploy to Hugging Face Spaces
- [ ] Daily scoring script for newly published CVEs
Output: public demo link.

## 8. Repo structure

```
bug-risk-radar/
  CLAUDE.md            this file
  README.md
  requirements.txt
  .gitignore           .venv/, data/raw/, data/interim/, large parquet
  data/
    raw/               downloads (not committed)
    processed/         cves.parquet, data_card.md, splits
  src/
    download.py        fetch cvelistV5, KEV, EPSS, NVD
    parse_cves.py      JSON to table, CNA container only
    label.py           join KEV, build y and days_to_kev
    features.py        TF-IDF, structured, flags, vendor history
    embed.py           sentence embeddings (cached)
    cv.py              expanding-window splits with grouping
    models.py          model definitions and grids
    evaluate.py        PR-AUC, top-k, bootstrap, BH
    survival.py        Kaplan-Meier, Cox
  notebooks/
    01_eda.ipynb
    02_baselines.ipynb
    03_models.ipynb
    04_final_test.ipynb
    05_survival.ipynb
  reports/
    figures/
    tables/
  app/                 Streamlit app (Phase 7)
```

Conventions: random seed 42 everywhere; cache parsed data and embeddings; save every chart to `reports/figures/` with a descriptive name; small, frequent commits.

## 9. App spec (Phase 7, optional)

- Input: a bug description (required path) or a CVE ID (app fetches the description). Optional vendor, product, CNA CVSS vector.
- Output:
  1. Exploit probability and risk tier (High, Medium, Low).
  2. CNA severity score beside it, to show severity is not risk.
  3. Top reasons (SHAP or lasso words) highlighted in the text.
  4. Five most similar past CVEs (KNN on embeddings) with KEV status.
  5. For known CVEs: EPSS and KEV status for comparison.
- Extra page: today's new CVEs ranked by the model.
- Hosting: Hugging Face Spaces.
- Caveat shown in app: a prioritization aid, not a guarantee; labels are incomplete.

## 10. Course deliverables

- In-class presentation (~5 min): 3 to 5 slides covering five parts: motivation; model formulation; data and data handling; algorithms and metrics; results. Submitted before class.
- Final report: slide deck, first 10 to 15 slides on problem, motivation, background and review, data cleaning and engineering, model setup, findings and limitations, followed by a detailed appendix on data, methods and findings.
- Code and data submitted with the report.
- AI-use declaration required: name the tools (Claude chat for planning and explanation, Claude Code for implementation assistance) and what Arjun did himself.
- Grader expectations: core concepts (regularization, cross-validation, confusion matrix), more than one ML method, merged datasets, large data (n x p of 100,000 or more), clear feature engineering.

## 11. Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| Few positives (~1,700), few in test set | Class weights, regularization, pretrained embeddings, train from 2010, bootstrap CIs |
| Incomplete labels | State as limitation; optional check with other KEV catalogs |
| Leakage (adp SSVC, NIST timing, post-exploit edits) | Leakage rules in section 3; sensitivity checks |
| Leakage via references added after exploitation | References excluded from main model; sensitivity run only |
| H2 confounded by NIST prioritizing KEV entries | H2 run only on the H2 window with verified coverage |
| Label maturity | Report with and without last 3 months before cutoff |
| Unfair EPSS timing | Reference only, with caveat |
| Large raw data (~500 MB zip) | Parse once to Parquet; cache embeddings |
| Scope creep | Scope tiers in section 5 |

## 12. Prior work to cite

- EPSS v3, Jacobs et al. 2023: https://arxiv.org/abs/2302.14172
- EPSS original, Jacobs et al. 2019: https://arxiv.org/abs/1908.04856
- Expected Exploitability, Suciu et al., USENIX Security 2022: https://www.usenix.org/conference/usenixsecurity22/presentation/suciu
- Early and Realistic Exploitability Prediction of Just-Disclosed Software Vulnerabilities, ICSE 2025 (closest prior work): https://conf.researchr.org/details/icse-2025/icse-2025-journal-first-papers/24/Early-and-Realistic-Exploitability-Prediction-of-Just-Disclosed-Software-Vulnerabilit
- CVE Exploitability Model (TextCNN plus CVSS, uses NVD fields and sampled negatives): https://huggingface.co/sumitp76/cve-exploitability
- exploit.ai (TF-IDF plus logistic, time split; code skeleton): https://github.com/rameshchauhan01/exploit.ai
- CSA note on the NVD triage overhaul: https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-nvd-enrichment-overhaul-20260429-csa/
- CISA Vulnrichment (the adp container to exclude): https://github.com/cisagov/vulnrichment

What is new here: day-one CNA-only features on post-April 2026 data, an explicit test of how much NIST enrichment adds (H2) in a window where that test is fair, a survival view of exploitation speed (H3) and explicit handling of three leakage paths most prior models ignore (ADP SSVC, NIST timing and post-exploit references).

## 13. Current status

- Topic confirmed by Prof. Rai. Project name: Bug Risk Radar.
- Phase 0 done (2026-11-12): `.venv` built on Python 3.14.7 (all packages have wheels, smoke test passed for xgboost and pygam), `requirements.txt` pinned (151 lines), repo skeleton and `.gitignore` created, README written, git identity confirmed. `brew install libomp` was needed for XGBoost on Mac.
- Open issues: none. Nothing pushed yet (waiting for Arjun).
- Phase 1 done (2026-11-12): all sources downloaded 2026-11-12 (KEV catalog 2026.11.10, NVD release v2026.11.12-010015). `data/processed/cves.parquet` has 365,933 rows and 1,751 positives (0.48%). 131,265 near-duplicate groups, largest 844 (Linux kernel batch). No `adp` columns, no duplicate IDs, 0 parse errors. Full numbers in `data/processed/data_card.md`.
- KEV accounting: 1,779 entries; 0 missing from cvelistV5; 28 dropped as published before 2010; 1,751 kept.
- Rule 3: by CNA `providerMetadata.dateUpdated` 639 of 1,751 positives were updated after KEV listing. By record-level date it is all 1,751 (ADP updates), as expected.
- Data cutoff date: **2026-11-12**. Right-censoring date for survival and anchor for the last-3-months check (47,616 rows and 76 positives in that window).
- Surprises to know: 2026 has 96,872 published CVEs (about double 2025) with a 0.22% positive rate (label immaturity). 223 positives have a KEV date before the publish date (57 by more than one day). `nvd_vuln_status` separates labels (positives Analyzed, negatives mostly Modified), so it is never a feature.
- **OPEN DECISION (H2 window):** the strict rule (NIST-sourced CVSS, CWE and CPE each above 95 percent for both labels, every year) fails for all of 2020 to 2023. CPE passes everywhere. CVSS passes in 2020 and 2021 only (2022 positives 90.0, 2023 positives 84.2 and negatives 92.8). NIST CWE fails everywhere (55 to 83 percent) because NIST often adds no CWE of its own when the CNA gave one. NIST analysis status (Analyzed or Modified) is 100 percent for both labels in all four years. Needs Arjun's call before Phase 5; no years dropped yet.
- Note: the grouping rule cannot split a group across years (same publish day), so it only matters for CV inside a training span such as tuning.
- Nothing from Phase 1 pushed yet.
- Next step: Phase 2 (EDA), after Arjun reviews Phase 1 and settles the H2 window.

## 14. Decision log

| # | Decision | Reason |
| --- | --- | --- |
| 1 | Main model uses CNA container only | Matches what defenders see on day one |
| 2 | H2 tested on 2020 to 2023 CV years, not the test set | NIST prioritizes KEV entries from 2024 onward, so NIST presence leaks the label |
| 3 | References excluded from main model | Current snapshot includes links added after exploitation |
| 4 | Near-duplicates grouped by CNA + date + vendor + product | Simple, reproducible rule that stops batch leakage across folds |
| 5 | Fresh `.venv` in the repo | Clean, reproducible `requirements.txt` |
| 6 | Scope tiers instead of a dated schedule | Finish as early as possible; core work first |
| 7 | Keep Python 3.14.7 (only version installed; CLAUDE.md says 3.11+) | Every required package resolved with prebuilt wheels and passed a smoke test |
| 8 | Installed `libomp` with Homebrew (approved by Arjun) | XGBoost cannot load without the OpenMP runtime on macOS |
| 9 | EPSS download deferred to Phase 5 | Benchmark only and historical files do not change |
| 10 | NVD feeds downloaded for 2020 to 2026 only; coverage check uses CVEs with ID year 2020 or later (6,837 older IDs published 2020+ excluded) | Enough for the H2 coverage check; older IDs would look unenriched only because their feeds were not fetched |
| 11 | Rule 3 uses CNA `providerMetadata.dateUpdated`; record-level `dateUpdated` also stored | ADP updates bump the record-level date on every KEV entry |
| 12 | CNA CVSS keeps the newest version present (4.0, 3.1, 3.0, 2.0) with a version column; description accepts language codes starting with "en" | Per Arjun |
| 13 | Placeholder vendor or product names (n/a, unknown, unspecified and similar) count as missing, so the CVE forms its own group | Stops unrelated CVEs with no real vendor from being merged into one group |
| 14 | NIST fields stored in a separate file (`nvd_enrichment.parquet`); `ref_` columns kept in `cves.parquet` but excluded from the main model | Makes accidental use in the main model harder (rules 2, 6 and 7) |
