# Bug Risk Radar

**Can we tell which software bugs attackers will use, on the day they are published?**

**Short answer: yes, partly.** With a budget of 100 new bugs a month, Bug Risk Radar catches 34% of the
bugs attackers used, against 17% when sorting by severity.

Arjun Abbimutt Nagendra Kumar · UT Austin · Fall 2026

---

## Background

Every software bug that matters gets a public ID, a **CVE**. About 48,000 CVEs were published in 2025
(48,150 are in my data), more than 130 every day. Security teams cannot fix them all at once, so they have to choose.

Only a tiny share is ever used in a real attack. In my data, 1,751 of 365,933 CVEs published since 2010
(0.48%, about 1 in 200) are on CISA's list of bugs known to be exploited. The hard part is finding that
1 in 200 early.

For years teams sorted bugs by **CVSS**, a 0 to 10 severity score. But severity measures how bad a bug
could be, not how likely anyone is to attack it.

Many teams also relied on NIST's National Vulnerability Database (**NVD**), which adds its own severity
score, weakness type and product list to each CVE. On April 15, 2026 NIST moved to risk-based triage:
roughly 80% of new CVEs no longer get that extra data, and about 29,000 waiting CVEs were set to "Not
Scheduled" ([CSA research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-nvd-enrichment-overhaul-20260429-csa/)).
Most new bugs now arrive with only a short description, a vendor, a product and sometimes
the reporting organization's own score.

The question: **using only what is known on the day a bug is published, can a model pick out the bugs
attackers will use, and how much does NIST's extra data really add?**

## Glossary

| Term | Full form | In plain words |
|---|---|---|
| CVE | Common Vulnerabilities and Exposures | The public ID and short description of one software bug, for example CVE-2021-44228 (Log4Shell) |
| CNA | CVE Numbering Authority | The organization that gives a bug its CVE ID and writes the first description, such as Microsoft or GitHub |
| NIST | National Institute of Standards and Technology | The US government agency that runs the NVD |
| NVD | National Vulnerability Database | NIST's database, which adds its own CVSS, CWE and CPE to each CVE |
| CVSS | Common Vulnerability Scoring System | A 0 to 10 score for how bad a bug could be (severity, not likelihood of attack) |
| CWE | Common Weakness Enumeration | A label for the kind of mistake, for example CWE-79 for cross-site scripting |
| CPE | Common Platform Enumeration | A standard name for an affected product and version |
| CISA | Cybersecurity and Infrastructure Security Agency | The US agency that keeps the list of bugs known to be exploited |
| KEV | Known Exploited Vulnerabilities catalog | CISA's list of CVEs with evidence of real attacks. This is my label: on the list means exploited |
| EPSS | Exploit Prediction Scoring System | A daily probability that a CVE will be exploited in the next 30 days |
| FIRST | Forum of Incident Response and Security Teams | The global group that publishes EPSS |
| ADP | Authorized Data Publisher | An organization allowed to add data to a CVE record after it is published, as CISA does |
| SSVC | Stakeholder-Specific Vulnerability Categorization | A decision scheme. CISA's ADP data has an SSVC "Exploitation" field that would give away the answer, so I never use it |
| PR-AUC | Area under the precision-recall curve | How well a ranking puts the rare exploited bugs at the top. Random scores about the share of exploited bugs (0.003 on my test set) |
| ROC-AUC | Area under the receiver operating characteristic curve | The chance that a random exploited bug is ranked above a random other bug. 0.5 is a coin flip |
| TF-IDF | Term frequency times inverse document frequency | A way to turn text into numbers that gives distinctive words more weight |
| SHAP | SHapley Additive exPlanations | A way to split one prediction into the push from each input |
| MLP | Multilayer perceptron | A small neural network |
| XGBoost | eXtreme Gradient Boosting | A library that builds many small decision trees, each one fixing the mistakes of the last |
| CI | Confidence interval | A range that shows how sure a number is. A 95% CI that does not include zero means the difference is unlikely to be chance |

### Methods in plain words

- **Ridge and lasso.** Logistic regression that predicts a yes or no answer, with a penalty that keeps
  word weights small. Ridge shrinks all weights; lasso sets most of them to exactly zero, which leaves a
  readable list of words.
- **Paired bootstrap.** Redraw the test bugs at random 1,000 times (exploited and other bugs drawn
  separately) and score two methods on the same draws each time. The spread of the differences gives the
  95% CI.
- **Kaplan-Meier curve.** The share of bugs that have reached the KEV list by each day after
  publication.
- **Log-rank test.** Checks whether Kaplan-Meier curves for different groups differ by more than chance.
- **Cox model.** A regression for time until an event, here listing on KEV, that can use several inputs
  at once.
- **Hazard ratio.** The Cox model's effect size. 2 means a bug with that trait is listed at twice the
  rate; 1 means no effect.

## Hypotheses

| # | What I expected | How I tested it | Verdict |
|---|---|---|---|
| **H1** | A model that sees only day-one information beats sorting by CVSS severity | Trained on 2010 to 2024, then scored all 145,022 CVEs from 2025 to 2026 once. Paired bootstrap (1,000 resamples) of the PR-AUC difference, ridge model minus CVSS ranking, written down before the test set was scored | **Supported.** Ridge beats CVSS ranking by +0.032 PR-AUC (95% CI +0.021 to +0.050) |
| **H2** | NIST's extra data (CVSS, CWE, CPE) does not improve the day-one model | 2021 only, the one year where NIST coverage did not depend on whether a bug was exploited. The same ridge model with and without NIST fields, paired bootstrap. Then repeated with NIST fields rebuilt from the NVD change history as they stood 7 days after publication | **Rejected on today's database; holds when NIST data is measured as it stood a week after publication.** Today's database: +0.021 PR-AUC (95% CI +0.003 to +0.052). A week after publication: -0.010 (95% CI -0.032 to +0.011) |
| **H3** | Among exploited bugs, day-one features predict how fast a bug reaches the KEV list | 872 exploited CVEs published from 2022 on. Kaplan-Meier curves by attack vector with a log-rank test, then a Cox model | **Supported.** Attack vectors differ (log-rank p = 9.3e-05) and a named vendor doubles the listing rate (hazard ratio 2.13, 95% CI 1.64 to 2.76). The CNA score and keyword flags show no clear effect |

## The data

Everything is public and free. All sources were downloaded on the same day, 2026-11-12 (my cutoff).

| Source | What it is | What it does in this project |
|---|---|---|
| [CVE List (cvelistV5)](https://github.com/CVEProject/cvelistV5) | Every CVE record: description, vendor, product, versions, dates and the CNA's own score and weakness type | The features. I use only the CNA's part of each record, so the model sees what a defender sees on day one. 365,933 CVEs from 2010 to 2026 after filtering |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | CISA's list of exploited CVEs with the date each was added | The label (1,751 exploited) and the listing dates for the timing analysis |
| [NVD feeds](https://github.com/fkie-cad/nvd-json-data-feeds) and the NVD change-history API | NIST's added CVSS, CWE and CPE, plus a record of every change NIST made | Only for H2, never for the main model |
| [EPSS](https://www.first.org/epss/) | FIRST's daily exploitation probability for each CVE | A benchmark only, never a feature. It uses information from after publication |

## How the model works

**Bug Risk Radar** is a ridge logistic regression. For each new CVE it reads:

- the description as TF-IDF word and word-pair weights, after removing sentences that announce an attack;
- the CNA's own CVSS parts (score, attack vector, privileges required, user interaction and the rest);
- the vendor and the CNA;
- engineered flags such as "remote" and "unauthenticated", plus the description length and counts of
  affected products and versions;
- the vendor's activity in the last 365 days: how many of its CVEs were published and how many reached the
  KEV list before this bug came out.

I tried six models: ridge, lasso, Naive Bayes, random forest, XGBoost and an MLP on sentence embeddings.
I compared them with four baselines: random order, sorting by CVSS, a logistic model on the structured
fields only and a linear probability model.

Testing respects time. Each model trains on earlier years and is scored on the next year, five times
(2020 to 2024), so no model ever sees the future. The 2025 to 2026 CVEs were locked away and scored
once, after every setting was frozen. The main measure is PR-AUC, because exploited bugs are rare.

| Model | Mean PR-AUC, 5 yearly folds |
|---|---|
| Ridge (Bug Risk Radar) | 0.0754 |
| Lasso | 0.0707 |
| XGBoost | 0.0523 |
| Random forest | 0.0481 |
| MLP on embeddings | 0.0422 |
| Logistic, structured fields only (baseline) | 0.0374 |
| Naive Bayes | 0.0331 |
| CVSS ranking (baseline) | 0.0147 |
| Linear probability model (baseline) | 0.0131 |
| Random (baseline) | 0.0071 |

## Traps I found

None of these raised an error. Each one would have bent the results.

- **Hindsight wording.** Some descriptions say the bug is already being attacked, either when published or in a later edit. Apple's say "Apple is aware of
  a report that this issue may have been exploited." Words like "wild" (as in "exploited in the wild")
  give the answer away. I first removed only the phrases, but the model learned the leftover "Apple is"
  and its validation score more than doubled. I now remove the whole sentence, using the same rule as a
  flag that marks 10.8% of exploited CVEs and 0.09% of all others.
- **The year column.** The model first saw each bug's publication year. Every test year lies outside the
  training years, so the model was guessing a trend it could never check. I removed it, and a test now
  fails if a year column comes back.
- **The KEV backfill in November 2021.** CISA started the KEV list on 2021-11-03 and added 291 older
  CVEs that month. For bugs published before then, "time to listing" measures the launch, not the
  attackers: the median is 580 days for 2010 to 2024 but 11.7 days for bugs published 2022 to 2024.
- **The vendor placeholder bug.** Many records give the vendor as "n/a". My cleanup stripped the slash
  before checking for placeholders, so "n a" became one huge fake vendor. After the fix, 35.3% of CVEs
  have no usable vendor.
- **Records edited after listing.** About half of recently exploited CVEs had their CNA record changed in
  some way (description, references or other fields) after they reached the KEV list (48% for 2025, 52%
  for 2026). So the record I train on is often a later version. Training without those records, the model still found exploited bugs 19.7 times better than
  chance, against 16.0 times for the main model.
- **NIST edits after listing.** For the 215 exploited CVEs of 2021, NIST changed at least one field after
  the KEV date for 79.5% of them (CWE 51%, CPE 61%, CVSS 9%). That is why H2 had to be rechecked with
  the data as it stood at the time.

## The story in 9 charts

### 1. Only about 1 in 200 bugs is ever exploited

![positive rate by year](reports/figures/slide_positive_rate_by_year.png)

**What I did.** Counted, for each publication year, the share of CVEs that later reached the KEV list.

**What it shows.** 1,751 of 365,933 CVEs (0.48%). The share peaks at 1.07% in 2021 and is lowest in
2026 (0.22%), because bugs published this year have had little time to be attacked and listed.

**In plain words.** Almost every bug is never attacked. Finding the few that are is a needle in a
haystack.

### 2. Severity helps, but even "critical" bugs are rarely attacked

![exploit rate by severity](reports/figures/slide_exploit_rate_by_cna_cvss_band.png)

**What I did.** Grouped 2010 to 2024 CVEs by the CNA's own severity score. The four severity bands
cover only CVEs where the CNA gave a score; the gray bar is the 146,729 CVEs with no CNA score (0.62%
exploited).

**What it shows.** Low 0.09%, Medium 0.19%, High 0.77% and Critical 2.48% exploited.

**In plain words.** Higher severity does mean more risk, but only about 1 critical bug in 40 is
exploited. Sorting by severity alone sends a team to many bugs nobody attacks.

### 3. Exploited bugs reach the KEV list within weeks

![time to KEV](reports/figures/slide_kaplan_meier_time_to_kev.png)

**What I did.** For CVEs published 2022 to 2024 (after the KEV list existed), measured the days from
publication to listing, using a Kaplan-Meier curve.

**What it shows.** Of the 458 exploited bugs, the median reached the list in 11.7 days. 47% were listed
within 7 days, 59% within 30 and 89% within a year.

**In plain words.** When a bug gets attacked, it usually happens fast. A warning is most useful when it
comes early, ideally on day one.

### 4. Some words give the answer away

![word association](reports/figures/slide_word_association_top20.png)

**What I did.** Tested 9,910 words, one at a time, for a link with exploitation (Fisher's exact test),
then controlled false discoveries at 5% (Benjamini-Hochberg). 411 words passed.

**What it shows.** The strongest are hindsight words (gray bars): 40% of the 263 descriptions with "wild"
are exploited, 47% of the 100 with "actively" and 36% of the 163 with "aware." Below them are real
day-one words such as "elevation," "microsoft" and "windows."

**In plain words.** Some descriptions already say the bug is being attacked. A model trained on them
would be reading the answer, so I remove those sentences first.

### 5. Half of recent exploited bugs were edited after listing

![edited after listing](reports/figures/slide_edited_after_listing.png)

**What I did.** For each exploited CVE, compared the CNA's last update date with the KEV listing date.

**What it shows.** 6% of exploited 2019 bugs had their CNA record changed in some way (description,
references or other fields) after listing. For 2022 and 2023 it is 65%,
and for 2025 and 2026 it is 48% and 52% so far.

**In plain words.** The record I see today is often not the one a defender saw on day one. I tested
training without these records and the model held up.

### 6. The 100-bug budget

![100 bug budget](reports/figures/slide_100_bug_budget.png)

**What I did.** On the 2025 to 2026 test set (scored once), took the top 100 CVEs of each month by each
method and counted how many exploited bugs landed there.

**What it shows.** Bug Risk Radar catches 34% of the exploited bugs, EPSS 24%, CVSS ranking 17% and a
random pick 2%. The lead over EPSS is significant: +10.1 percentage points (95% CI +3.9 to +15.7).

**In plain words.** A team that can look at 100 new bugs a month finds twice as many attacked bugs with
this model as with severity, and more than with EPSS even though EPSS uses information from after
publication.

### 7. Bug Risk Radar beats severity on bugs it has never seen (H1)

![test precision-recall curves](reports/figures/slide_test_pr_curves.png)

**What I did.** Drew precision-recall curves for the 145,022 test CVEs (414 exploited).

**What it shows.** PR-AUC: Bug Risk Radar 0.046 (95% CI 0.035 to 0.064), CVSS ranking 0.014, random
0.003. EPSS reaches 0.058, but the gap with Bug Risk Radar is not significant (-0.012, 95% CI -0.040
to +0.014). Its ROC-AUC is 0.663 against 0.888 for Bug Risk Radar. The paired difference with CVSS
ranking is +0.032 (95% CI +0.021 to +0.050), so H1 holds.

**In plain words.** On bugs it never saw, the model is more than three times as good as severity on the
main measure, and it ranks the bulk of bugs better than EPSS.

### 8. NIST data looks useful today, not on the day it mattered (H2)

![H2 hindsight](reports/figures/slide_h2_hindsight.png)

**What I did.** For 2021, added NIST's CVSS, CWE and CPE to the model. Once with today's database, once
with the fields rebuilt from NIST's change history as they stood 7 days after each bug was published.

**What it shows.** With today's database NIST adds +0.021 PR-AUC (95% CI +0.003 to +0.052). As it stood
a week after publication it adds -0.010 (95% CI -0.032 to +0.011). At that point only 65% of 2021 CVEs
had a NIST score at all.

**In plain words.** When NIST had scored a bug, its score helped a little (+0.012 among bugs NIST had
scored by day 7). But a week after publication, a third of 2021 bugs had no NIST data yet, so on the day
it mattered NIST added nothing.

### 9. Local bugs are listed fastest

![KM by attack vector](reports/figures/slide_km_by_attack_vector.png)

**What I did.** For the 872 exploited CVEs published from 2022 on, drew a Kaplan-Meier curve of time to
listing for each attack vector and compared them with a log-rank test. Then fit a Cox model.

**What it shows.** Median days to listing: local 0, no CNA vector 5.5, network 8.9 and adjacent 63
(only 13 bugs). The groups differ (p = 9.3e-05). In the Cox model a bug with a named vendor is listed
about twice as fast (hazard ratio 2.13), and the vendor's KEV activity in the last 365 days speeds it up
further (hazard ratio 1.14 per log unit, 95% CI 1.08 to 1.20).

**In plain words.** Bugs with a named vendor, especially one attackers recently targeted, get listed
faster. The severity score says nothing about speed.

## Conclusion

Yes, partly. Using only what is known on the day a bug is published, Bug Risk Radar finds about 1 in 3
exploited bugs within a budget of 100 a month, twice as many as sorting by severity and more than EPSS
at the same budget. NIST's extra data looks valuable in today's database, but measured as it stood a
week after publication it adds nothing, so losing it costs less than it seems. The catch is that the
labels and even the "day-one" text keep changing after the fact, so every number here is a careful
estimate rather than a final answer.

## Limitations

- **KEV labels are incomplete.** A bug that is not on the list may still have been attacked. "Not
  exploited" really means "not known to be exploited."
- **Day-one text is only approximately day one.** The CVE List is a current copy, and about half of
  recently exploited records were changed in some way after listing. I remove hindsight sentences and tested
  training without edited records, but I cannot recover the original text.
- **H2 rests on one year.** Only 2021 passed the fairness rule (215 exploited bugs), so the intervals are
  wide. In the point-in-time check the model was trained on years with full NIST data, so the 35% of
  2021 bugs with no NIST data yet were unusual inputs to it.
- **EPSS has a timing advantage.** It is scored from information gathered after publication (a median of
  1 day later in my data), so it is a reference, not a fair day-one contest.
- **The 2026 labels are immature.** Bugs published in 2026 have had weeks or months to be attacked and
  listed, so their exploit rate (0.22%) will rise.
- **XGBoost drifts on 2026.** Its PR-AUC fell from 0.063 on 2025 bugs to 0.009 on 2026 bugs, when a flood
  of Chrome and Oracle CVEs filled its top picks. The ridge model held up better (0.078 to 0.042).
- **The Cox model breaks one assumption.** Vendor history violates proportional hazards (p below 0.001),
  so its hazard ratio is an average over time, not a constant effect.

## What is next

- Score each day's new CVEs automatically and publish the ranked list.
- Check the labels against other lists of exploited bugs, such as CIRCL and ENISA, since KEV misses some.
- Retrain every month so the model keeps up with drift, like the 2026 shift in which organizations
  publish CVEs.

## How to reproduce

I ran this on Python 3.14 on an Apple Silicon Mac with 16 GB of RAM. Raw data is not in the repo; the
download scripts fetch it. `data/processed/sample_cves.parquet` (5,000 rows: all 512 exploited CVEs from
2021 to 2023 plus 4,488 random others) is a small sample to look at. The sources change every day (new CVEs,
new KEV entries and NIST edits), so a fresh download gives slightly different numbers than my
2026-11-12 snapshot.

```bash
git clone https://github.com/Arjunn28/bug-risk-radar.git
cd bug-risk-radar
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
brew install libomp                     # XGBoost needs OpenMP on a Mac
python -m ipykernel install --prefix .venv --name bug-risk-radar --display-name "Bug Risk Radar (.venv)"
python -m pytest                        # leakage tests
```

Then run the steps in order, from the repo root:

```bash
# 1. Data (about 15 minutes, 4 GB on disk)
python -m src.download                  # writes the cutoff date once and refuses to run twice
python -m src.parse_cves
python -m src.label
python -m src.checks                    # writes data/processed/data_card.md
python -m src.embed                     # sentence embeddings, about 25 minutes
python -m src.embed --masked

# 2. Exploration and baselines
jupyter nbconvert --to notebook --execute --inplace notebooks/01_eda.ipynb
jupyter nbconvert --to notebook --execute --inplace notebooks/02_baselines.ipynb

# 3. Core models, each as its own process (see the OpenMP note)
python -m src.run_core --prepare
for m in naive_bayes lasso ridge random_forest xgboost; do python -m src.run_core --model $m; done
OMP_NUM_THREADS=1 python -m src.run_core --model mlp
python -m src.run_core --edge random_forest
python -m src.run_core --edge xgboost
python -m src.run_core --summary
python -m src.leak_check
python -m src.finalize --finalists lasso ridge xgboost
jupyter nbconvert --to notebook --execute --inplace notebooks/03_models.ipynb

# 4. Test-year data (EPSS daily files are 1.3 GB)
python -m src.download phase5

# 5. Final test: scores 2025 to 2026 once, then refuses to run again
python -m src.final_test

# 6. Analyses that read the saved scores
for step in epss metrics h2 h2_fields sensitivity sensitivity_extra interpret lasso_chart epss_compare xgb_diagnosis survival shap_chart budget_chart edited_chart; do
  python -m src.phase5 $step
done

# 7. NIST change history for H2 (needs a free NVD API key in .env as NVD_API_KEY=...)
python -m src.nvd_history stage_a
python -m src.nvd_history stage_b_fetch
python -m src.nvd_history stage_b
python -m src.phase5 h2_hindsight_chart
jupyter nbconvert --to notebook --execute --inplace notebooks/04_final_test.ipynb
jupyter nbconvert --to notebook --execute --inplace notebooks/05_survival.ipynb
```

`config/final_config.json` records that the test set was scored once, with the commit and a checksum of
the scores. To score it again, the `test_set_touched` flag has to be reset on purpose.

**OpenMP note.** Running the random forest, XGBoost and the PyTorch neural network in one Python process
made the network hang once. Now each model runs as its own process and the network runs with
`OMP_NUM_THREADS=1`. A test checks that importing the model code loads neither XGBoost nor PyTorch.

## Repo

```
CLAUDE.md               project handoff, status and the full decision log
config/                 final_config.json: frozen settings and the test scoring record
src/                    download, parse_cves, label, checks, features, embed, cv, models, evaluate,
                        run_core, finalize, leak_check, final_test, phase5, nvd_history
tests/                  leakage tests (python -m pytest)
notebooks/              01_eda, 02_baselines, 03_models, 04_final_test, 05_survival
data/processed/         data_card.md and sample_cves.parquet (the full tables are not committed)
reports/figures/        all charts; slide_* files are listed in SLIDE_CANDIDATES.md
reports/tables/         every results table behind the numbers in this README
reports/test_scores/    the saved test scores and EPSS matches
```
