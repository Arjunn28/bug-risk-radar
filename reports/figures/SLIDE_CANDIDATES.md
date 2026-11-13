# Slide candidates (files starting with `slide_`)

All use 2010 to 2024 data except the year chart, which shows all years. Made by `notebooks/01_eda.ipynb`.

| # | File | Message | Where it fits |
|---|---|---|---|
| 1 | slide_positive_rate_by_year.png | About 1 in 200 CVEs is later confirmed exploited | Motivation and imbalance |
| 2 | slide_exploit_rate_by_cna_cvss_band.png | Higher CNA severity means higher exploit rate, but even Critical is only 2.5% | The CVSS baseline we must beat |
| 3 | slide_exploit_rate_by_vendor.png | Some vendors are exploited far more often than average | Vendor features |
| 4 | slide_word_association_top20.png | Description words carry signal, with a hindsight warning (gray bars) | Text features and leakage care |
| 5 | slide_kmeans_cluster_exploit_rate.png | Some kinds of bugs are exploited 5x more than average | Embeddings and unsupervised view |
| 6 | slide_kaplan_meier_time_to_kev.png | Once the catalog exists, exploited bugs reach KEV within weeks | Why day-one scoring matters |

Appendix charts: exploit_rate_by_cna, exploit_rate_by_cwe, cna_cvss_distribution_by_label, pca_embeddings_by_label, vendor_dendrogram.
