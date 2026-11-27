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
- Avoid the words "quietly" and "silently" in all written output.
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
- So H2 is run on CV validation years where NIST enrichment does not depend on exploitation. Candidate years are 2020 to 2023 (pooled across qualifying folds only).
- A year qualifies for H2 if (a) NIST analysis status (Analyzed or Modified) is at least 95% for both labels, and (b) for each NIST field (CVSS, CWE, CPE) coverage differs by no more than 5 percentage points between exploited and non-exploited CVEs. Drop any year that fails (b) and record it in section 14. Result (decision 15): only 2021 qualifies.
- In the H2 model only, a missing NIST field is encoded as "not provided". The main model never sees NIST fields or their missingness. `nvd_vuln_status` is never a feature in any model.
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
- [x] Positive rate by year, vendor, CWE, CNA; CVSS distribution exploited vs not
- [x] Word association tests with Benjamini-Hochberg
- [x] Embeddings; PCA 2D plot by label; K-means clusters with exploit rate; vendor dendrogram
- [x] Kaplan-Meier curve of time to exploitation
Output: EDA notebook and 4 to 6 candidate slide charts.

### Phase 3: Features and baselines (Ch 3, 4)
- [x] Feature pipeline: TF-IDF (unigrams and bigrams, min_df 5), structured CNA fields, engineered flags, past-only vendor history (no references)
- [x] Baselines: random, CVSS ranking, logistic on structured features, linear probability model with interaction
- [x] Expanding-window grouped CV harness and metric functions
Output: `src/features.py`, `src/evaluate.py`, baseline results table.

### Phase 4: Model suite (Ch 4, 6, 7, 8, 9, 10)
- [x] Lasso and ridge logistic; tune C by CV
- [x] Naive Bayes
- [ ] LDA on PCA components; KNN on embeddings (Tier 2, after Phase 5)
- [ ] Linear SVM with calibration (Tier 2, after Phase 5)
- [x] Random forest; XGBoost (tune depth, learning rate, n_estimators)
- [ ] Pruned tree (Tier 2, after Phase 5)
- [ ] GAM (extension, Tier 2, after Phase 5)
- [x] MLP on embeddings plus structured features with early stopping
Output: CV results table; best 2 to 3 models chosen for the test set.

### Phase 5: Final test, inference and hypotheses (Ch 5, 11, 13)
- [x] Retrain chosen models on 2010 to 2024; score 2025 to 2026 once
- [x] Bootstrap CIs; paired bootstrap for H1
- [x] H2 ablation on the H2 window (section 2), paired bootstrap
- [x] EPSS comparison with timing caveat
- [x] Cox model for H3; log-rank test across attack vectors
- [x] SHAP summary, top lasso words (tree rules wait for the Tier 2 pruned tree)
- [x] Sensitivity checks: label maturity, post-KEV updates, reference features added back
Output: results tables and final charts in `reports/`.

### Phase 6: Final report and packaging
- [x] Clean notebooks; reproducible run order; README with how to run
- [x] Export all slide charts to `reports/figures/`
- [x] Processed data sample plus download scripts for submission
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
- Phase 1 done (2026-11-12): all sources downloaded 2026-11-12 (KEV catalog 2026.11.10, NVD release v2026.11.12-010015). `data/processed/cves.parquet` has 365,933 rows and 1,751 positives (0.48%). 235,003 near-duplicate groups after the vendor placeholder fix (decision 18), largest 844 (Linux kernel batch). No `adp` columns, no duplicate IDs, 0 parse errors. Full numbers in `data/processed/data_card.md`.
- KEV accounting: 1,779 entries; 0 missing from cvelistV5; 28 dropped as published before 2010; 1,751 kept.
- Rule 3: by CNA `providerMetadata.dateUpdated` 639 of 1,751 positives were updated after KEV listing. By record-level date it is all 1,751 (ADP updates), as expected.
- Data cutoff date: **2026-11-12**. Right-censoring date for survival and anchor for the last-3-months check (47,616 rows and 76 positives in that window).
- Surprises to know: 2026 has 96,872 published CVEs (about double 2025) with a 0.22% positive rate (label immaturity). 223 positives have a KEV date before the publish date (57 by more than one day). `nvd_vuln_status` separates labels (positives Analyzed, negatives mostly Modified), so it is never a feature.
- H2 window decided (decision 15): only 2021 qualifies (215 positives).
- Note: the grouping rule cannot split a group across years (same publish day), so it only matters for CV inside a training span such as tuning.
- Phase 1 is pushed to origin main.
- Phase 2 done (2026-11-12, committed locally, not pushed). `notebooks/01_eda.ipynb` (kernel `bug-risk-radar`), 11 figures in `reports/figures/` (6 marked `slide_`, list in `SLIDE_CANDIDATES.md`), tables in `reports/tables/`, embeddings cached in `data/interim/` (all-MiniLM-L6-v2, 366k x 384). Feature-influencing analyses used 2010 to 2024 only: 220,911 rows, 1,337 positives (0.61%).
- Phase 2 findings. Severity: exploit rate by CNA band is Low 0.09%, Medium 0.19%, High 0.77%, Critical 2.48%, no score 0.62%, so CVSS is a real baseline. Top vendors (at least 50 CVEs): sonicwall 8.5%, drupal 5.7%, zyxel 5.4%, ivanti 5.3%. Top CNA: Citrix 16.0%. Word tests: 411 of 9,910 words BH-significant at FDR 0.05 (311 enriched in exploited); top 20 all still significant at group level. K-means (k=24, silhouette only 0.034, so weak structure): top cluster 3.06% (5x average), bottom 0.03%.
- Phase 2 caveats found. (1) Hindsight wording: the top words include wild, exploited, aware, actively, report and attacker, which look written after exploitation. (2) The KEV catalog launched 2021-11-03 and 291 of 1,751 positives were added that month, so time to KEV for older CVEs measures the launch. For CVEs published 2022 to 2024 (n=458 exploited) the median is 11.7 days, 47% within 7 days, 59% within 30, 89% within 365. (3) 35.3% of rows have no usable vendor (99.4% before 2017) and 599 positives are among them. (4) Vendor aliases such as microsoft and microsoft corporation are separate keys.
- Phase 2 open decisions are resolved (decisions 22 to 24).
- Phase 2 is pushed to origin main.
- Phase 3 done (2026-11-12, committed locally, not pushed). Code: `src/features.py` (hindsight masking, static features, vendor history, fold-safe `FoldFeaturizer`), `src/evaluate.py`, `src/cv.py` (5 expanding-window folds), `src/models.py` (4 baselines), `tests/test_leakage.py` (7 tests, mutation-checked: breaking the code makes them fail). Notebook `notebooks/02_baselines.ipynb`, tables in `reports/tables/baseline_cv_results_*.csv`.
- declared_exploited shares (all years): 13.71% of positives vs 1.45% of negatives. Strict phrases only: 10.79% vs 0.13%. Bare word "exploited" only: 2.91% vs 1.31%. For 2010 to 2024: 14.88% vs 1.61%.
- Baseline results, mean over the 5 folds, all rows: PR-AUC random 0.0071, CVSS ranking 0.0147, logistic on structured features 0.0389, linear probability (AV x PR) 0.0131. ROC-AUC 0.50, 0.57, 0.80, 0.65. Precision at top 100 per month 0.0069, 0.0237, 0.0438, 0.0215. Recall at top 100 per month 0.051, 0.175, 0.322, 0.161. On the CNA-scored subset CVSS ranking reaches PR-AUC 0.0249 and ROC-AUC 0.753; logistic 0.0391 and 0.815. The structured logistic's strongest coefficients are vendor and CNA identity, nothing label-like.
- Phase 3 open issues: (1) CV1 CNA-scored subset has only 40 exploited CVEs, so it is noisy. (2) The logistic uses balanced weights with C=1 and 557 features, so it is miscalibrated (Brier 0.17) and needs tuning in Phase 4. (3) Vendor aliases still unmerged: qnap vs qnap systems, adobe vs adobe systems incorporated. (4) pub_year is a numeric feature, so folds extrapolate the year trend. (5) The sensitivity run that keeps hindsight phrases is planned for Phase 5 (the featurizer already has a mask switch).
- Phase 3 is pushed to origin main.
- Phase 4 done (2026-11-12, committed locally, not pushed). Six core models tuned on CV3 to CV5 and reported on all five folds (`notebooks/03_models.ipynb`, `reports/tables/phase4_results_all_models_*.csv`, `config/final_config.json`). Mean PR-AUC over 5 folds: ridge 0.0754, lasso 0.0707, XGBoost 0.0523, random forest 0.0481, MLP 0.0422, structured logistic 0.0377, Naive Bayes 0.0331, CVSS ranking 0.0147, linear probability 0.0131, random 0.0071. Ridge ROC-AUC 0.861, precision at top 100 per month 0.061, recall 0.446.
- Finalists (decision 44): ridge (C=1), lasso (C=1) and XGBoost (depth 8, learning rate 0.05, 400 trees), all with Platt calibration. Mean Brier on CV3 to CV5 before and after Platt: lasso 0.0239 to 0.0048, ridge 0.0292 to 0.0048, XGBoost 0.0412 to 0.0049, against 0.0050 for a prevalence-only forecast. Calibrated probabilities are honest but barely sharper than the base rate.
- Leaks found and fixed during Phase 4: (1) phrase-level mask left "Apple is ..." fragments (CV4 lasso 0.219 to 0.087 after sentence-level removal); (2) sentence embeddings were built from raw text; (3) desc_len used raw text; (4) a numeric year; (5) cumulative vendor counts drifted with time. Leak check on every text model now flags only the bigram "ios 12" in CV2 (9 of 12 validation documents exploited, training precision 3.8%), which is Apple back-porting exploited-bug fixes to old devices in 2021, not boilerplate. The 168 descriptions that sentence removal would empty now lose only the hindsight clause and rank below other exploited CVEs (0.65 vs 0.81 mean percentile), though only 14 such rows fall in validation years.
- declared_exploited now fires on 504 rows: 189 of 1,751 positives (10.8%) and 315 of 364,182 negatives (0.09%).
- Phase 4 open issues: (1) ridge and lasso use the same features, so the final test has two near-twins plus one non-linear model. (2) XGBoost depth 8 and random forest min_samples_leaf=1 sit on the edge of what was tried; both extensions were adopted by the 0.003 rule. (3) Calibrated Brier is only about 2 to 4 percent better than the base-rate forecast. (4) The MLP hung once when run in the same process as XGBoost; fixed by separate processes (decision 42).
- Phase 4 is pushed to origin main.
- Phase 5 done (2026-11-12). Pre-registration commit 5839fc6 (pushed). Test set scored once by commit 9f64946 (scores in `reports/test_scores/test_scores.csv.gz`, sha256 924fd979...). All Phase 5 commits are pushed to origin main.
- Test set 2025 to 2026 (145,022 CVEs, 414 exploited, base rate 0.29%), PR-AUC with 95% CI: ridge 0.0457 (0.035 to 0.064), lasso 0.0379 (0.029 to 0.051), XGBoost 0.0163 (0.014 to 0.021), CVSS ranking 0.0137 (0.011 to 0.017), EPSS 0.0576 (0.038 to 0.084), random 0.0027. Ridge ROC-AUC 0.888 vs EPSS 0.663; ridge precision and recall at top 100 per month 0.062 and 0.343 vs EPSS 0.044 and 0.242. Ridge 2025 only 0.078, 2026 only 0.042, excluding last 3 months 0.055. XGBoost collapses in 2026 (0.009 vs 0.063 in 2025).
- H1 HOLDS: ridge minus CVSS ranking = +0.032 PR-AUC (95% CI +0.021 to +0.050). Also holds on the sensitivity (a) subset.
- H2 REJECTED as pre-registered: on 2021 (only qualifying year) NIST fields raise ridge PR-AUC from 0.088 to 0.109, difference +0.021 (95% CI +0.003 to +0.052). Per field: NIST CVSS alone +0.015 (CI excludes 0), CWE alone +0.008 and CPE alone -0.004 (CIs include 0). Caveat: NIST fields come from a current snapshot and may have been edited after KEV listing; the NVD change-history check could not be run (API too slow).
- EPSS: 144,754 of 145,022 test CVEs scored (all positives); median gap from publish day to first EPSS score 1 day, 99.5% within 1 day, max 85 days.
- Sensitivity (ridge, test): main 0.0457, lift 16.0x; (a) without CNA records updated after KEV 0.0282, lift 19.7x; (b) hindsight phrases kept 0.0544, lift 19.0x; (c) reference features added 0.0349, lift 12.2x; (d) excluding last 3 months 0.0549, lift 15.8x.
- Finding: 48.2% of 2025 and 51.6% of 2026 exploited CVEs had their CNA record updated after KEV listing (40 to 65% in 2021 to 2024, under 10% before 2020).
- H3 (exploited CVEs published 2022-01-01 onward, n=872): attack vector groups differ (log-rank p = 9.3e-05; median days to listing: local 0, no CNA vector 5.5, network 8.9, adjacent 63). Cox (concordance 0.67): has_vendor HR 2.13 (1.64 to 2.76), log vendor KEV in prior 365 days HR 1.14 per unit (1.08 to 1.20, proportional hazards violated, p < 0.001), local attack vector HR 1.28 (1.00 to 1.63), low privileges required HR 0.78 (0.62 to 0.98); CNA score and engineered flags not significant. The 2022 to 2024 check agrees.
- Phase 5 open issues: (1) lasso words at C=1 include memorized fragments such as "1036 cve"; a minimum document frequency for the slide is a presentation choice to decide. (2) XGBoost degrades sharply in 2026. (3) Notebooks 04 and 05 not yet written; results live in `src/phase5.py` outputs. (4) The about 50% post-KEV CNA edit rate weakens any strict day-one claim.
- Phase 5 additions (2026-11-12): ridge vs EPSS (secondary, EPSS has post-publication information): PR-AUC 0.0457 vs 0.0576, difference -0.012 (95% CI -0.040 to +0.014, inconclusive); precision at top 100 per month 0.062 vs 0.043, difference +0.018 (CI +0.007 to +0.028); recall 0.343 vs 0.242, difference +0.101 (CI +0.039 to +0.157). XGBoost 2026 diagnosis: the 2026 volume comes from different CNAs (GitHub_M 13%, VulnCheck 10.5%, Chrome, Oracle) than 2025 (Patchstack, VulDB, Wordfence); XSS words fell from 20% to 9.5% of documents and their protective SHAP effect shrank (-0.142 to -0.034); XGBoost's 2026 top 500 is 86% Chrome and Oracle CVEs with 3 of 430 exploited (5 of 500 vs 48 of 500 in 2025); the ranking only degrades at the head (ROC-AUC 0.817, exploited median at the 88th percentile).
- Phase 6 in progress (2026-11-12): notebooks 04 and 05 (read-only, with a sha256 check of the saved scores and a PR-AUC recomputation), README with the run order, libomp and OpenMP notes, `data/processed/sample_cves.parquet` (5,000 rows), `reports/figures/SLIDE_CANDIDATES.md` (12 slide charts). Not done: v1.0 tag (waiting for Arjun), final report and slide deck, Tier 2 extensions, Phase 7 app.
- NVD change-history check (2026-11-22, secondary, H2 verdict unchanged). Stage A: all 215 exploited 2021 CVEs have NIST history; 79.5% had some NIST field changed after the KEV date (CVSS 8.8%, CWE 51.2%, CPE 60.9%), 0.9% on the KEV day, but NIST CVSS was already set before listing for 97.2% and only 2.3% got their first NIST field after listing. Stage B: NIST fields rebuilt as they stood 7 days after publication for all 20,177 CVEs of 2021 (65% had NIST CVSS by then; rebuilt CVSS parts equal today's for 97.5%). With point-in-time fields the H2 gain disappears: all NIST fields -0.010 PR-AUC (95% CI -0.032 to +0.011), CVSS only -0.010 (-0.024 to +0.003), CWE only -0.016 and CPE only -0.016 (both CIs below zero). Among CVEs NIST had scored by day 7, CVSS gives the same small gain with point-in-time or today's values (+0.012 vs +0.011), so the snapshot gain reflects which CVEs had NIST data at all, not edited scores. 8 of the 215 positives were listed within 7 days.
- New charts: `slide_100_bug_budget.png` (recall at a monthly budget; at 100 per month ridge 34%, EPSS 24%, CVSS 17%, random 2%; values in `reports/tables/budget_curve.json`) and `slide_edited_after_listing.png`.
- 2026-11-23: README rewritten in the GridPulse style (question, background, glossary, hypotheses with verdicts, data, traps, the story in 9 charts, conclusion, limitations, reproduce). New chart `slide_h2_hindsight.png`. Notebooks 02 and 03 rerun so the declared-exploited and baseline tables match the word-boundary rule (decision 72); no test-set effect.
- Website built (2026-11-25, committed locally, not pushed, GitHub Pages not enabled; goes live after Dec 9 when Arjun says so). `docs/index.html` plus `docs/assets/` (vanilla HTML, CSS and JS, light and dark mode, phone layout). JSON from `python -m src.site_export`: `budget.json` 20 KB (7 KB gzip), `lasso_text.json` 2,849 KB (820 KB gzip, loaded only when the reader section comes near). Budget ranks reproduce `budget_curve.json` recall exactly at all 20 budgets (asserted). JS text scoring matches Python on 200 descriptions within 3.6e-15 (test `tests/test_site_parity.py`), masked text identical. 15 slide charts copied to `docs/assets/img/` (2.3 MB). Screenshots in `data/interim/site_shots/`. Review fixes (2026-11-26, decisions 80 to 84): test-set-only reader examples, true-position slider ticks, filtered reader lists, chart lightbox, 3.3× card headline, social preview tags and image, dot-field legend, hero stat pair.
- Next step: Arjun reviews Phase 6 and the website, then the v1.0 tag; Tier 2 extensions (LDA, KNN, SVM, pruned tree, GAM) and the report follow.

## 14. Decision log

| # | Decision | Reason |
| --- | --- | --- |
| 1 | Main model uses CNA container only | Matches what defenders see on day one |
| 2 | H2 tested on CV years 2020 to 2023 (narrowed by decision 15), not the test set | NIST prioritizes KEV entries from 2024 onward, so NIST presence leaks the label |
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
| 15 | H2 year rule: (a) NIST analysis status at least 95% for both labels; (b) CVSS, CWE and CPE coverage each within 5 points between labels. Result: 2020 fails (CWE gap 9.7), 2021 passes, 2022 fails (CVSS 7.1, CWE 13.5), 2023 fails (CVSS 8.6, CWE 13.7). H2 model encodes a missing NIST field as "not provided"; main model never sees NIST fields or missingness; `nvd_vuln_status` is never a feature | Per Arjun. Keeps the NIST coverage from revealing the label |
| 16 | `days_to_kev` clipped at 0 for survival; raw value kept as `days_to_kev_raw`; flag `kev_before_publish` marks 57 positives with KEV more than 1 day before publish; they stay positives | These are patched zero-days listed before the CVE record went public (none listed before the reserved date) |
| 17 | Groups never span years (a group is one publish day), so grouping only affects tuning inside a training span | Year-based splits already keep groups apart |
| 18 | Fixed placeholder vendor and product bug: "n/a" never matched because punctuation was stripped before the check. Now 35.3% of rows (99.4% before 2017) and 599 positives have no usable vendor. Groups went from 131,265 to 235,003 (largest still 844) | Makes decision 13 work as intended. Shows vendor features carry signal mainly from 2017 on |
| 19 | Feature-influencing EDA uses 2010 to 2024 only; year-level counts show all years | Keeps the 2025 to 2026 test set untouched |
| 20 | Embeddings: all-MiniLM-L6-v2, normalized, float16 cache in `data/interim`, all rows | Uses no labels, so one pass is safe. Reused in Phases 3 to 5 |
| 21 | Project-local Jupyter kernel `bug-risk-radar` registered inside `.venv` | The user-level `python3` kernel pointed to another project's venv (first EDA run used the wrong packages and was discarded) |
| 22 | Hindsight masking: phrase-level regex (in the wild, actively exploited, active exploitation, aware of ... reports or attacks, may or has been exploited, exploitation detected, plus the bare word exploited) blanked before TF-IDF in the main model. Single words like report and aware are never masked. `declared_exploited` (any phrase matched) is for reporting only and the featurizer rejects it. A sensitivity run that keeps the phrases is planned for Phase 5. Bare "exploited" also removes ordinary "can be exploited" wording, which is the conservative choice. Shares: 13.71% of positives vs 1.45% of negatives | Descriptions edited after exploitation would otherwise leak the label |
| 23 | H3 cohort is CVEs published 2022-01-01 onward. The Kaplan-Meier slide chart is remade on it, shown through 2024 so exploratory work leaves 2025 to 2026 untouched | The KEV catalog launched 2021-11-03 and 291 positives were added that month, so earlier CVEs measure the launch, not attacker speed |
| 24 | Vendor normalization strips trailing legal words (inc, corp, corporation, ltd, llc, co, gmbh, se, software) for vendors only, never emptying a name. Distinct vendors 25,226 to 24,901; groups 234,986 | Merges microsoft and microsoft corporation. Aliases like qnap vs qnap systems remain |
| 25 | TF-IDF (1 to 2 grams, min_df 5, sublinear), scalers and encoders are fit inside each fold on training years only (`FoldFeaturizer`); tests enforce it | Leakage rule for CV |
| 26 | Vendor history: KEV count is the vendor's KEV entries listed strictly before the CVE's publish day, excluding the CVE itself, using the listed CVE's own CNA vendor. Prior CVE count uses no labels. Missing vendor maps to unknown with both counts 0 and a has_vendor flag. Both are time-causal, so using earlier rows of any year is allowed. KEV count is zero for CVEs published before 2021-11-03 (limitation) | Per Arjun. Uses only information available on the publish day |
| 27 | CVSS baseline ranks by CNA base score with missing scores last; also reported on the subset with a CNA score. Ties in top-k are broken at random (seed 42); PR-AUC treats ties as one threshold | Fair handling of many tied scores |
| 28 | Top 100 per month: take the 100 highest scores in each calendar month, pool the picks. Precision is picks that are exploited over picks; recall is picks that are exploited over all exploited CVEs in the validation year. Brier is reported only for probability outputs (blank for random and CVSS). Random is the mean of 20 draws | Defines the metric precisely |
| 29 | Structured features keep a missing CNA score as 0 with an explicit has_cna_score flag, missing categories as "missing", and publication year as a numeric feature | Section 3 says keep missing plus a flag; year is listed as a day-one feature |
| 30 | Tests live in `tests/` (pytest, `pytest.ini`) | Rule 6 of the Phase 3 brief |
| 31 | `pub_year` removed from every feature matrix (it only splits and reports); `pub_month_s` stays. A test fails if any year column returns. The first Phase 4 results used it and were discarded | Validation and test years fall outside the training range, so a numeric year extrapolates |
| 32 | Vendor alias map restricted to the 48 pairs with a KEV entry in 2010 to 2024. 19 pairs found only through 2025 to 2026 KEV entries were dropped | The listing I used covered the full KEV catalog, which touched test-period labels |
| 33 | Sentence-level hindsight removal for the main model, using exactly the same compiled rule as declared_exploited and touching only flagged rows (512). Pattern 5 narrowed to "may have been exploited"; pattern 6 skips "could/might/would/should have been". The 16,198 figure was whitespace rejoining in a scratch script, not removal. Sensitivity run keeps all text | Per Arjun. "could have been exploited" is Mozilla boilerplate, not hindsight |
| 34 | Leak detector on every text model: per fold, vocabulary terms in at least 10 validation documents with validation precision above 50%, with training precision alongside, saved to `reports/tables/leak_check_<model>.csv`. MLP and random forest use the TF-IDF vocabulary as a proxy | Per Arjun |
| 35 | Dropping the 19 alias pairs found via 2025 to 2026 confirmed | Per Arjun |
| 36 | Vendor counts replaced by trailing 365-day windows: `vendor_cve_365d` (vendor CVEs published in the 365 days before, no labels) and `vendor_kev_365d` (vendor KEV entries added in the 365 days before, strictly before, excluding self), both log1p. Tests updated, including a CVE more than a year later | Per Arjun. Cumulative counts drifted with calendar time |
| 37 | Lasso grid adds C=3 (C=10 only if C=3 wins; C=1 won). Ridge grid extended to C=1, 3, 10 after C=0.3 sat on the edge; ridge converges (159 of 300 iterations, no warnings) | Per Arjun |
| 38 | desc_len computed on masked text; MLP and random forest use embeddings re-encoded from masked text (`embeddings_minilm_masked.npy`); raw-text embeddings only for the sensitivity run | Both were hindsight paths that the text mask did not reach |
| 39 | Phrase fallback for descriptions that sentence removal would empty (168 rows after the word-boundary fix): remove only the hindsight clause, from the comma or connector before it to the clause end, taking "as" and trailing dates with it, leaving no dangling fragments. Condition checked after the rerun: these rows rank below other exploited CVEs (mean percentile 0.65 vs 0.81 for lasso), so their text is kept. Pattern rule now uses word boundaries ("in the wild" no longer matches "wildcard") | Per Arjun. Empty text was a proxy for the hindsight flag (96th to 98th percentile) |
| 40 | Final ridge fits use tol=1e-4 and max_iter 1000; ridge grid extended to C=1, 3, 10 with a rule to extend further if 10 wins (C=1 won, so no further extension) | Per Arjun. The first ridge run chose the grid edge |
| 41 | Edge extensions on CV3 to CV5, adopted only if mean PR-AUC rises by at least 0.003: random forest min_samples_leaf=1 (0.0571 to 0.0610, adopted); XGBoost depth 8 with 400 trees (0.0542 to 0.0597, adopted); depth 8 with 800 trees (0.0560) and depth 6 with 800 trees (0.0504) were worse | Per Arjun |
| 42 | MLP hung (0 percent CPU, no result after 27 minutes) when run in the same process after the random forest and XGBoost. Cause not proven; consistent with two OpenMP runtimes in one process. Fix: each stage runs as its own process, MLP with OMP_NUM_THREADS=1 and torch.set_num_threads(1), training on MPS, xgboost imported lazily inside its runner (a test checks that importing the model code loads neither xgboost nor torch). A one-fold two-epoch smoke test finished in 4 seconds before the full run | Per Arjun |
| 43 | MLP epoch audit: 0 of 14 fits stopped within 5 epochs (median 15.5 trained, median best epoch 10.5), so the revised patience and learning-rate tuning was not run; it is available as `--edge mlp --margin 0` | Per Arjun's condition (most fits stopped within 5 epochs) was not met |
| 44 | Finalists for the test set: ridge C=1, lasso C=1 (kept for explainability) and XGBoost depth 8, learning rate 0.05, 400 trees. Platt calibration fit on pooled out-of-fold scores of CV1 to CV5 (validation years 2020 to 2024), applied to the final model trained on 2010 to 2024. All settings frozen in `config/final_config.json`; Phase 5 scores 2025 to 2026 once with no retuning | Best mean PR-AUC with a non-linear model for contrast. Isotonic lowers PR-AUC by creating ties |
| 45 | PRE-REGISTRATION (written and committed before the 2025 to 2026 test set is scored). Primary model: ridge with `config/final_config.json`. H1 and H2 are tested on ridge only and are the only confirmatory tests. Lasso (word explanations), XGBoost (SHAP, non-linear comparison), EPSS, the subsets and the sensitivity runs are secondary and descriptive. The test set is scored once; scores are saved and every later analysis reads the saved scores. No retuning | Fix the analysis before seeing the answer |
| 46 | H1 protocol: test set = CVEs published 2025-01-01 to 2026-11-12. Statistic = PR-AUC(ridge) minus PR-AUC(CVSS ranking: CNA base score, missing ranked last, ties treated as one threshold). Stratified paired bootstrap: 1,000 resamples, positives and negatives resampled separately with replacement, seed 42, the same indices for both scores. 95% percentile CI. H1 holds if the CI lies above zero. Ridge PR-AUC is computed on the Platt-calibrated score, which ranks identically to the raw score | Per Arjun |
| 47 | H2 protocol: window = validation years that passed the decision-15 rule, which is 2021 only. For each such year V, train ridge (frozen C=1 and settings) on 2010 to V-1 twice: (A) day-one features exactly as in the main model; (B) A plus NIST fields from source nvd@nist.gov only: CVSS base severity band and vector parts (AV, AC, PR, UI, S, C, I, A) as categories, first NIST CWE as a category (minimum count 30, fit on training years), and CPE presence plus CPE part types (application, OS, hardware), each with a "not provided" category. vulnStatus and cisaExploitAdd are never used. Statistic = PR-AUC(B) minus PR-AUC(A) on pooled validation predictions, stratified paired bootstrap as in H1. H2 holds if the 95% CI includes zero; also reported per year. The coverage rule is rechecked with the extended feeds and reported, but the primary H2 window stays 2021 | Per Arjun; window fixed by decision 15 |
| 48 | Exception: NVD feeds for 2010 to 2019 come from release v2026.11.13-010015 (the only release still published; downloaded 2026-11-12 local time, the cutoff day). Feeds for 2020 to 2026 remain from v2026.11.12-010015. Used only for H2 training years | The 2026-11-12 release was replaced upstream |
| 49 | Reporting plan: ridge, lasso, XGBoost (Platt-calibrated), CVSS ranking, EPSS and random (seed 42, plus the mean of 20 draws): PR-AUC with stratified bootstrap 95% CI, ROC-AUC, precision and recall at top 100 per month, Brier (probability outputs only; EPSS Brier compares a 30-day probability with an ever-exploited label). Windows: full test, 2025 only, 2026 only, and excluding CVEs published in the 3 months before the cutoff (published before 2026-08-12). EPSS score = earliest daily score on or after the publish date, gap in days recorded, missing ranked last; EPSS uses post-publication signals, so it is a benchmark with a timing caveat | Per Arjun |
| 50 | Sensitivity runs on the test set (ridge, PR-AUC with 95% CI), pre-specified and never used for model choice. Each retrains ridge with the frozen settings on 2010 to 2024: (a) CVEs whose CNA container was updated after KEV listing removed from training and test; (b) no hindsight masking (raw text and raw-text length); (c) reference features (log1p ref_count and ref_has_exploit_tag) added to the structured features; (d) label maturity, from the decision-49 window | Per Arjun |
| 51 | Interpretability and H3 plan: lasso top 25 positive and top 15 negative TF-IDF terms from the final lasso; SHAP for the final XGBoost on a test sample of all positives plus 20,000 random negatives (seed 42); permutation importance of the structured columns for ridge on the test set (mean PR-AUC drop over 5 repeats, seed 42). H3: exploited CVEs published 2022-01-01 onward, duration = days_to_kev clipped at 0, all events observed. Kaplan-Meier by CNA attack vector with a log-rank test; Cox model (Efron ties, penalizer 0.01) on CNA CVSS parts, vendor_kev_365d, has_vendor and the six engineered flags; hazard ratios with 95% CI; proportional hazards checked with scaled Schoenfeld residuals. Known bias: 2025 to 2026 exploited CVEs are observed only if listed by the cutoff, so a 2022 to 2024 Cox fit is reported as a check | Per Arjun |
| 52 | H2 window failures: every candidate year passes condition (a) (NIST analysis 99.9% or more for both labels). 2020 fails (b) on CWE (gap 9.7 points, 8.0 with extended feeds); 2022 fails (b) on CVSS (7.1) and CWE (13.5); 2023 fails (b) on CVSS (8.6) and CWE (13.7, 14.3 with extended feeds). Only 2021 qualifies | Per Arjun |
| 53 | H2 caveat analyses, verdict unchanged (rejected as pre-registered): per-field ablation on 2021 (CVSS alone +0.0145, CI +0.005 to +0.028; CWE alone +0.0075, CI -0.005 to +0.028; CPE alone -0.0040, CI -0.013 to +0.007). The NVD change-history lookup was skipped: the API returned 3 of 215 histories in about 40 minutes (timeouts) | Per Arjun |
| 54 | Every sensitivity run reported with PR-AUC, base rate, lift over base rate and ROC-AUC. H1 rerun on the run (a) subset holds (retrained ridge +0.020, CI +0.009 to +0.044; frozen ridge +0.012, CI +0.005 to +0.029) | Per Arjun. Run (a) halves the base rate, so raw PR-AUC alone misleads |
| 55 | Finding reported on its own: share of exploited CVEs whose CNA record was updated after KEV listing is 48.2% for 2025 and 51.6% for 2026 | Per Arjun |
| 56 | Implementation fixes with no effect on any pre-registered statistic: EPSS lookup rewritten with a hash index; the featurizer saved at scoring time (before optional extra columns existed) falls back to the default columns; Cox design drops the four *_missing indicators that duplicated 1 - has_cna_score; slide titles padded. H1 statistic identical after the rerun | Integrity of the record |
| 57 | Verdicts: H1 holds; H2 rejected as pre-registered; H3 supported for vendor features and attack vector, not for CNA score or engineered flags | Pre-registered rules applied as written |
| 58 | Lasso slide chart shows only terms with training document frequency of at least 50 (1,457 of the 2,448 non-zero terms qualify). Display filter only; the model is unchanged and the unfiltered table stays in `lasso_top_terms.csv` | Per Arjun. Hides memorized one-off fragments |
| 59 | Secondary comparison, ridge minus EPSS on the test set, 1,000 stratified paired resamples (seed 42): PR-AUC -0.012 (CI -0.040 to +0.014), precision at top 100 per month +0.018 (CI +0.007 to +0.028), recall +0.101 (CI +0.039 to +0.157). Labeled secondary with the EPSS timing caveat (earliest score on or after the publish day, median gap 1 day) | Per Arjun. Not a pre-registered test |
| 60 | XGBoost 2026 collapse (PR-AUC 0.063 in 2025, 0.009 in 2026) is diagnosed as a CNA mix shift: a Chrome and Oracle flood fills its top 500, and the XSS words it relied on halved in prevalence. Descriptive, no retuning | Per Arjun |
| 61 | Data card limitation added: the H3 vendor-history covariate violates proportional hazards (p below 0.001), so its hazard ratio is a time-average; local attack vector and high attack complexity are mildly non-proportional | Per Arjun |
| 62 | Phase 6 packaging: read-only notebooks 04 and 05, README run order, a 5,000-row sample (all 512 exploited CVEs of 2021 to 2023 plus 4,488 random others, seed 42), slide list of 12 charts. `python -m src.download phase5` is now a command-line option. v1.0 not tagged | Per Arjun |
| 63 | SHAP slide chart relabeled with plain names (for example "CNA: Microsoft", "Vendor KEV entries, last 365 days", "CVSS user interaction: required", 'Word: "cross"'). The values had not been saved, so the SHAP values were recomputed from the same saved XGBoost model and the same seed-42 sample; the recomputed mean absolute SHAP matches the saved importance table for all 40 listed features (maximum difference 4.5e-09). The top 20 SHAP values are now saved in `data/interim/xgboost_shap_top20.npz` and a `label` column was added to `xgboost_shap_importance.csv`. No refit and no test rescoring; display change only | Per Arjun |
| 64 | NVD API key kept in `.env` (git-ignored, owner-only permissions), read by `src/nvd_history.py` and sent as the apiKey header, never printed or saved. A key was committed once through github.com (commit 96d533d); `.env` was untracked in a596a22, Arjun replaced the key, and history is not purged at Arjun's request | Keep secrets out of the repo |
| 65 | The earlier failure of the history lookup could not be reproduced: urllib and requests both answer in under a second now. Likely cause: API slowness that evening plus the keyless limit and long backoffs. New client: requests with timeout=60, 1 request per second with the key (6.5 seconds without), every response cached and resumable | Per Arjun |
| 66 | Stage A (secondary): for the 215 exploited 2021 CVEs, NIST-sourced changes after the KEV date: any field 79.5%, CVSS 8.8%, CWE 51.2%, CPE 60.9%; same-day changes 0.9%; NIST CVSS set before listing 97.2%; first NIST field only after listing 2.3%. Saved in `h2_nvd_history_2021_positives.csv` and `h2_nvd_history_summary.json` | Per Arjun |
| 67 | Stage B (secondary, H2 verdict unchanged): NIST CVSS, CWE and CPE rebuilt from the change history as of 7 days after publication for every 2021 CVE (date-range pages 2021-01-01 to 2022-01-08, NIST-sourced events only, CVSS base score computed from the vector with the standard v3 and v2 formulas, which match the snapshot scores 100%). Frozen ridge trained on 2010 to 2020 with today's snapshot as in the pre-registered H2, evaluated on the point-in-time 2021 fields with the same paired bootstrap, overall and per field, plus a run without the 8 positives listed within 7 days and a diagnostic subset of CVEs NIST had scored by day 7. Result: the snapshot gain (+0.021) does not survive point-in-time fields (-0.010, CI -0.032 to +0.011). Caveat: 35% of 2021 CVEs had no NIST fields at day 7, a "not provided" state rarely seen in training, so part of the drop is a train and evaluation mismatch | Per Arjun |
| 68 | Charts from saved files only (no refits, test set untouched): "The 100-bug budget" (recall at 25 to 500 CVEs per month for ridge, EPSS, CVSS ranking and random as the mean of 20 draws; values in `budget_curve.json`) and "Edited after listing" (share of exploited CVEs whose CNA record changed after KEV listing, by year) | Per Arjun |
| 69 | Working style: avoid the words "quietly" and "silently" in all written output | Per Arjun |
| 70 | New chart `slide_h2_hindsight.png` ("NIST data looks useful today, not on the day it mattered"): 2021 PR-AUC difference vs day-one with 95% CI for all NIST fields, CVSS, CWE and CPE, today's snapshot vs point in time (day 7), read only from `h2_point_in_time_day7.csv` | Per Arjun |
| 71 | README rewritten following the GridPulse structure and voice (first person, short sentences). H2 verdict wording: "Rejected on today's database; holds when NIST data is measured as it stood a week after publication", with both numbers. Every number comes from saved tables, the data card or saved notebook output; the "Apple is" leak size is described in words because it lives only in the decision log | Per Arjun |
| 72 | Stale tables refreshed: `declared_exploited_shares*.csv` and the baseline CV tables were produced before the word-boundary fix to the hindsight rule (decision 39). Rerunning notebook 02 moves the exploited share flagged from 10.85% to 10.79% (189 of 1,751) and the structured logistic baseline mean CV PR-AUC from 0.0377 to 0.0374 (ROC-AUC 0.795 to 0.800); notebook 03 rerun so the combined Phase 4 tables match. CV only; the test set and the frozen models are untouched | Found while checking README numbers against saved tables |
| 73 | README review fixes (Arjun): EPSS PR-AUC gap stated as not significant (-0.012, CI -0.040 to +0.014) and the top-100 recall lead as significant (+10.1 points, CI +3.9 to +15.7); CNA records described as "changed in some way", not rewritten; H3 flags "show no clear effect"; added a short answer, "How the model works" with the Phase 4 mean CV table, the CSA source and 48,150 CVEs for 2025, CI in the glossary, "Methods in plain words", "What is next" and a fresh-download note. Numbers from saved tables only | Accuracy and readability review |
| 74 | Website in `docs/` for GitHub Pages: one static page, no build step, no frameworks. JSON exported by `src/site_export.py` from saved scores and the frozen models only; no refit and no evaluation rescoring. Not pushed and Pages not enabled until Arjun says so (after Dec 9) | Per Arjun |
| 75 | Hero figure "about 6,300 new bugs a month" is the mean of the 22 full test months (6,272.5, rounded to the nearest hundred); November 2026 is partial (cutoff 2026-11-12) and left out | Every number from saved data |
| 76 | Budget widget: each exploited test CVE carries its rank inside its publication month for ridge, EPSS and CVSS, using the same seeded tie-break as `topk_per_month`; the export asserts these ranks reproduce the saved recall curve. Random lights the expected count (saved random recall times 414) along a fixed seed-42 order | The dots must agree with the chart and README |
| 77 | Text demo is text only: the frozen lasso's TF-IDF weights on the masked description, ported to JS (same masking rule, sentence split, clause fallback and token pattern). idf is recomputed in float64 from document counts on both sides because sklearn stores it in float32 (relative difference 9.4e-08). The percentile compares with the same text-only score on the 2025 to 2026 test text. Labeled as a text-only demo | Exact parity needs the full vocabulary, so the file is large and lazy-loaded |
| 78 | Demo examples: Log4Shell (CVE-2021-44228), CVE-2025-53770 (exploited, has a hindsight sentence that is removed on screen) and CVE-2025-11241 (a 2025 Wordfence cross-site scripting CVE, not exploited, closest to the median text score) | Shows a famous bug, the masking and a typical bug |
| 79 | Footer links: GitHub repo, LinkedIn (linkedin.com/in/arjun-an) and portfolio (ai-with-arjun.vercel.app), with the caveat "A prioritization aid, not a guarantee. Labels are incomplete." `.claude/launch.json` (local preview server) is not committed | Per Arjun |
| 80 | Reader examples come only from the 2025 to 2026 test set (the export asserts it): CVE-2025-53770 (SharePoint, exploited), CVE-2025-5777 (CitrixBleed 2, NetScaler, exploited, KEV 2025-07-10) and CVE-2025-11241 (WordPress plugin XSS, not exploited). Log4Shell dropped because it is in the training data. CitrixBleed 2 lands at the 45th percentile on text alone, which shows the limits of a text-only score | Per Arjun |
| 81 | Reader display filter: a term is hidden from the lists and the highlighting if any of its words is an sklearn English stop word or it appears in fewer than 50 training documents. Scoring is unchanged and uses every term; the parity test is unaffected | Per Arjun. Bigrams such as "and does" are hidden too, so the rule applies to every word of a term |
| 82 | "It works on new bugs" card headline is 3.3× (test PR-AUC 0.0457 vs 0.0137, both from the saved test table) with the +0.032 CI and the EPSS line kept | Per Arjun |
| 83 | Social preview: Open Graph and Twitter tags plus `docs/assets/og.png` (1200 x 630, built by `og_image()` in `src/site_export.py` from `budget_curve.json`). og:url, og:image and the canonical link use full URLs on https://arjunn28.github.io/bug-risk-radar/ because link-preview crawlers do not resolve relative image paths; every on-page link stays relative | Previews only work with absolute image URLs |
| 84 | Chart images open in a native `<dialog>` lightbox (click, Enter or Space; Esc, the close button or a backdrop click closes it; focus returns to the image). Slider ticks are placed at their true values along the thumb's travel | Per Arjun |
