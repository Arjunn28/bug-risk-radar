# Slide charts (files starting with `slide_`)

Fourteen charts are ready. For the five-minute talk, the five in bold carry the story. Made by `notebooks/01_eda.ipynb` and `src/phase5.py`.

## Problem and data (2010 to 2024 unless noted)
| # | File | Takeaway |
|---|---|---|
| 1 | **slide_positive_rate_by_year.png** | About 1 in 200 CVEs is later confirmed exploited. |
| 2 | slide_exploit_rate_by_cna_cvss_band.png | Higher CNA severity means higher exploit rate, but even Critical is only 2.5%. |
| 3 | slide_exploit_rate_by_vendor.png | Some vendors are exploited far more often than the 0.6% average, for example SonicWall at 8.5%. |
| 4 | slide_word_association_top20.png | Description wording carries signal, and gray bars mark hindsight wording that the main model removes. |
| 5 | slide_kmeans_cluster_exploit_rate.png | Some kinds of bugs are exploited 5x more often than average. |
| 6 | slide_kaplan_meier_time_to_kev.png | Once the KEV catalog exists, exploited bugs reach it within weeks (median 11.7 days for 2022 to 2024). |

## Results (test set 2025 to 2026)
| # | File | Takeaway |
|---|---|---|
| 7 | **slide_test_pr_curves.png** | On new CVEs ridge (PR-AUC 0.046) beats CVSS ranking (0.014) and is close to EPSS (0.058), which uses information from after publication. |
| 8 | **slide_h1_bootstrap_difference.png** | H1 holds: ridge beats CVSS ranking by +0.032 PR-AUC (95% CI +0.021 to +0.050). |
| 9 | **slide_h2_bootstrap_difference.png** | H2 is rejected as pre-registered: in 2021 NIST fields add +0.021 PR-AUC (CI +0.003 to +0.052), mostly from CVSS. |
| 10 | slide_lasso_words.png | The words that raise or lower the score, limited to words seen in at least 50 training descriptions. |
| 11 | slide_shap_summary.png | XGBoost leans on a Microsoft CNA, the CNA score, the number of versions and the absence of XSS or plugin wording. |
| 12 | **slide_km_by_attack_vector.png** | Local-attack bugs are listed on KEV fastest (median 0 days), network 8.9 and adjacent 63 (log-rank p = 9.3e-05). |
| 13 | slide_100_bug_budget.png | At 100 CVEs reviewed per month, Bug Risk Radar catches 34% of exploited bugs, against 24% for EPSS, 17% for CVSS ranking and 2% for random. |
| 14 | slide_edited_after_listing.png | About half of recently exploited CVEs had their CNA record changed after KEV listing (65% for 2022 and 2023), so a current snapshot is not a true day-one view. |

## Appendix charts
exploit_rate_by_cna, exploit_rate_by_cwe, cna_cvss_distribution_by_label, pca_embeddings_by_label, vendor_dendrogram, baseline_pr_auc_by_fold, phase4_pr_auc_by_fold.
