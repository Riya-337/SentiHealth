# SentiHealth detection models: measured results

Generated 2026-12-02T16:54:23+00:00. **Data: synthetic** (`ml/simulate_events.py`), test period 2025-03-14 08:33:00+00:00 to 2025-03-16 23:58:00+00:00, 49,294 rows (Low 48,601 / Medium 526 / High 167). Attack family held out of training: `credential_stuffing`.

## Tier classification (test period)

| System | Accuracy | Macro P | Macro R | Macro F1 | High recall | High precision | ROC-AUC | ECE |
|---|---|---|---|---|---|---|---|---|
| XGBoost (calibrated) | 0.9968 | 0.897 | 0.892 | 0.879 | 0.958 | 0.693 | 0.948 | 0.003 |
| XGBoost + cost policy | 0.9969 | 0.895 | 0.902 | 0.882 | 0.988 | 0.688 | 0.948 | 0.003 |
| Random Forest (single, calibrated) + cost policy | 0.9988 | 0.996 | 0.961 | 0.977 | 0.988 | 0.988 | 0.979 | 0.001 |
| Rules only (deployed: failed logins) | 0.9926 | 0.795 | 0.554 | 0.616 | 0.054 | 0.391 | n/a | n/a |
| Expert rules only (thresholds) | 0.7593 | 0.456 | 0.834 | 0.475 | 0.976 | 0.335 | n/a | n/a |
| XGBoost + cost policy + rules (max tier) | 0.9966 | 0.883 | 0.893 | 0.867 | 0.988 | 0.650 | n/a | n/a |

## Per-family detection (XGBoost + cost policy)

| Family | Rows | Correct tier | Row detection (>= Medium) | Campaign detection |
|---|---|---|---|---|
| brute_force | 9 | 1.000 | 1.000 | 1.000 (1 campaigns) |
| brute_force_slow (stealthy) | 344 | 1.000 | 1.000 | 1.000 (2 campaigns) |
| ddos_mild | 72 | 0.014 | 1.000 | 1.000 (2 campaigns) |
| ddos_severe | 50 | 1.000 | 1.000 | 1.000 (1 campaigns) |
| exfiltration | 71 | 0.986 | 0.986 | 1.000 (2 campaigns) |
| exfiltration_slow (stealthy) | 3 | 1.000 | 1.000 | 1.000 (1 campaigns) |
| insider_offhours (stealthy) | 110 | 0.291 | 0.300 | 0.750 (4 campaigns) |
| normal | 48,537 | 1.000 | false alarms 0.0001 (High 0.0001) | |
| ransomware | 34 | 0.971 | 0.971 | 1.000 (1 campaigns) |
| recon | 64 | 1.000 | 0.000 | 0.000 (4 campaigns) |

## Isolation Forest (unsupervised, trained on normal rows only)

ROC-AUC attack vs normal: 0.998

| Threshold | False alarms (normal) | Recall (all attacks) | Recall on held-out family |
|---|---|---|---|
| fpr_1pct | 0.0259 | 0.988 | 1.000 |
| fpr_5pct | 0.1075 | 0.999 | 1.000 |
| fpr_10pct | 0.1709 | 1.000 | 1.000 |
| fpr_0p5pct | 0.0098 | 0.967 | 1.000 |

Held-out family `credential_stuffing` (171 rows, never in training): XGBoost row detection 0.19883040935672514, campaign detection 1.0, Random Forest row detection 0.12280701754385964.

## Latency

XGBoost (calibrated): 0.002 ms/row in batch, 0.61 ms for a single row.

## Limits

- Every number above is on simulated data. Normal behaviour and attacks were written by the same author as the features, so real-world performance is unknown until the pipeline is run on real logs.
- No number in this file is adjusted, filtered or re-sampled to look better or worse; `ml/evaluate.py` writes what it measures.
