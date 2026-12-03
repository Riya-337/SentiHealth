# Baselines and ablations: SentiHealth XGBoost vs published-style insider-threat / UEBA detectors

Generated 2026-12-02T15:29:58+00:00. **All data is simulated** (`ml/simulate_events.py`, 14 days, 120 users per seed, 5 seeds: 0, 1, 2, 3, 4). Normal behaviour and attacks were written by the same author as the features and the detectors, so these numbers compare methods on a synthetic benchmark; they are not evidence of performance on real hospital logs, and a method that happens to match the simulator's structure (for example a supervised model trained on the same attack generators) is favoured.

## Protocol

- Per seed: simulate, build the 29 windowed features, split by time 70 / 15 / 15 % (train / validation / test), as `ml/train.py` does. `credential_stuffing` is removed from training and validation; it appears only in the test period. Held-out-family recall is measured on every row of that family.
- Test period per seed: about 51,852 rows, 782 attack rows (18 of the held-out family). A row is one entity-minute (user@ip); consecutive rows of one campaign are not independent.
- Target: attack (any family, including `recon`, which the tier model labels Low) vs normal. Columns marked *non-recon* leave recon rows out of the positives.
- Operating points: the score threshold is the 99th (1 % FPR) or 99.9th (0.1 % FPR) percentile of validation normal rows, then applied unchanged to the test period. The *test FPR* column shows what actually happened; where it differs from the target, the validation-to-test shift in normal behaviour is the reason.
- Baselines: `xgboost` (the deployed model family: multiclass tier model, score = 1 - P(Low); one fixed configuration, balanced weights, depth 6, early stopping on validation, no isotonic calibration since it does not change ranking), `iforest` (normal rows only), `mahalanobis` (one-class, normal rows), `user_z` (per-user z-score UEBA on nine behaviour features), `autoencoder` (sklearn MLPRegressor 29-16-8-16-29, reconstruction error), `logistic` (balanced), `tuned_rules` (OR of per-feature thresholds grid-searched on validation by coordinate descent; see the thresholds in the JSON).
- Statistics: mean over seeds with a 95 % bootstrap interval of the mean over seeds, in brackets. With 5 seeds this interval is coarse. Paired tests of XGBoost minus the baseline: exact Wilcoxon signed-rank over seeds (with 5 seeds its smallest possible two-sided p is 0.0625, so it cannot reach 0.05 for n <= 5), and a paired entity-cluster bootstrap inside each seed (200 resamples, differences averaged over seeds; it covers sampling variation of entities within the simulator, not variation of the simulator itself). A result is called significant below only if the cluster-bootstrap p < 0.05.

## Table 1: ranking quality (attack vs normal, test period; mean over seeds [95 % CI])

| method | AUROC | AUPRC | AUROC non-recon | AUPRC non-recon |
|---|---|---|---|---|
| xgboost | 0.996 [0.992, 0.999] | 0.964 [0.938, 0.982] | 0.997 [0.992, 1.000] | 0.980 [0.962, 0.992] |
| iforest | 0.996 [0.994, 0.999] | 0.958 [0.947, 0.970] | 0.996 [0.993, 0.999] | 0.958 [0.947, 0.970] |
| mahalanobis | 0.997 [0.994, 0.999] | 0.930 [0.898, 0.953] | 0.996 [0.994, 0.999] | 0.923 [0.885, 0.949] |
| user_z | 0.987 [0.983, 0.990] | 0.791 [0.757, 0.825] | 0.986 [0.982, 0.990] | 0.802 [0.767, 0.832] |
| autoencoder | 0.986 [0.970, 0.995] | 0.905 [0.848, 0.952] | 0.985 [0.968, 0.995] | 0.900 [0.844, 0.948] |
| logistic | 0.978 [0.967, 0.988] | 0.962 [0.954, 0.970] | 0.977 [0.965, 0.987] | 0.959 [0.950, 0.968] |
| tuned_rules | 0.955 [0.943, 0.968] | 0.903 [0.885, 0.926] | 0.952 [0.940, 0.967] | 0.899 [0.877, 0.925] |

## Table 2: operating point at 1 % FPR chosen on validation (%)

| method | test FPR | attack recall | recall non-recon | attack precision | High-tier recall | High-tier precision | held-out family recall |
|---|---|---|---|---|---|---|---|
| xgboost | 1.3 [0.8, 2.0] | 96.4 [93.4, 98.7] | 98.0 [96.2, 99.2] | 56.6 [43.9, 65.6] | 96.0 [94.7, 97.3] | 16.5 [12.5, 22.0] | 75.8 [67.9, 82.4] |
| iforest | 2.2 [1.8, 2.6] | 98.1 [96.4, 99.6] | 98.0 [96.3, 99.5] | 40.9 [37.7, 45.5] | 96.2 [91.6, 99.5] | 11.8 [9.4, 14.7] | 100.0 [100.0, 100.0] |
| mahalanobis | 1.0 [0.8, 1.2] | 95.1 [91.6, 97.4] | 94.8 [91.0, 97.2] | 60.6 [55.8, 64.0] | 91.5 [87.0, 96.0] | 17.2 [13.5, 21.0] | 100.0 [100.0, 100.0] |
| user_z | 0.8 [0.8, 0.9] | 85.4 [81.3, 89.5] | 90.5 [87.4, 93.8] | 61.0 [58.6, 63.5] | 77.3 [68.3, 88.0] | 16.8 [12.2, 23.0] | 100.0 [100.0, 100.0] |
| autoencoder | 1.5 [1.1, 2.0] | 91.6 [86.1, 95.6] | 91.1 [85.0, 95.4] | 49.2 [42.8, 56.8] | 85.8 [77.2, 93.8] | 13.5 [10.6, 16.6] | 100.0 [100.0, 100.0] |
| logistic | 2.2 [1.1, 3.3] | 97.2 [96.2, 98.1] | 97.1 [95.9, 98.0] | 45.3 [34.2, 56.3] | 89.7 [85.3, 94.1] | 12.6 [8.4, 18.2] | 5.4 [0.3, 11.1] |
| tuned_rules | 0.8 [0.6, 1.0] | 90.7 [87.9, 93.6] | 90.2 [87.1, 93.4] | 63.8 [60.2, 67.0] | 87.0 [82.0, 90.7] | 18.7 [13.0, 25.3] | 69.2 [51.3, 87.2] |

## Table 3: operating point at 0.1 % FPR chosen on validation (%)

| method | test FPR | attack recall | recall non-recon | attack precision | High-tier recall | High-tier precision | held-out family recall |
|---|---|---|---|---|---|---|---|
| xgboost | 0.1 [0.1, 0.2] | 91.3 [87.9, 94.3] | 96.3 [94.0, 98.6] | 90.9 [88.4, 93.5] | 93.0 [90.0, 95.8] | 27.7 [21.0, 35.0] | 46.3 [38.1, 55.2] |
| iforest | 0.1 [0.1, 0.2] | 86.1 [77.8, 93.4] | 87.2 [79.2, 93.8] | 91.5 [90.4, 92.6] | 80.4 [63.2, 92.5] | 24.7 [19.8, 29.6] | 100.0 [100.0, 100.0] |
| mahalanobis | 0.1 [0.1, 0.2] | 80.1 [72.6, 86.3] | 78.8 [70.3, 85.8] | 90.3 [86.4, 94.0] | 59.3 [44.5, 76.6] | 20.8 [12.8, 30.2] | 100.0 [100.0, 100.0] |
| user_z | 0.1 [0.1, 0.1] | 57.2 [48.8, 66.9] | 60.6 [51.8, 70.4] | 89.8 [86.8, 93.6] | 38.3 [29.1, 47.7] | 18.3 [12.5, 24.9] | 68.5 [55.0, 78.2] |
| autoencoder | 0.1 [0.1, 0.1] | 81.3 [73.8, 88.8] | 81.1 [73.5, 88.3] | 93.2 [89.4, 95.9] | 62.1 [47.8, 77.9] | 22.4 [13.6, 32.8] | 98.4 [95.1, 100.0] |
| logistic | 0.2 [0.1, 0.2] | 93.8 [92.6, 94.9] | 93.4 [92.0, 94.7] | 90.2 [87.0, 93.2] | 82.5 [75.5, 89.4] | 24.2 [16.9, 31.9] | 3.3 [0.0, 8.2] |
| tuned_rules | 0.0 [0.0, 0.1] | 82.1 [71.2, 89.3] | 82.6 [73.2, 89.3] | 96.5 [92.5, 99.8] | 71.3 [43.9, 88.4] | 25.4 [14.3, 36.2] | 55.0 [39.1, 69.9] |

High-tier recall = share of tier-High rows flagged at the operating point; High-tier precision = share of flagged rows that are tier High (flags also include Medium and Low attacks, so this is low by construction for a binary detector).

Deployed XGBoost with its native argmax tier (no threshold tuning): High-tier recall 88.1 %, High-tier precision 88.1 %, attack recall at predicted tier >= Medium 89.0 % at 0.022 % false alarms. The tuned rule at its own native threshold (score >= 1): test FPR 0.58 %, recall 90.0 %, precision 71.4 %, held-out family recall 68.7 %.

## Table 4: XGBoost minus each baseline, paired tests

Mean difference over seeds (percentage points for recall, absolute for AUROC/AUPRC); p from the within-seed cluster bootstrap where available, otherwise Wilcoxon over seeds. 'W' is the exact Wilcoxon p over seeds. Seeds won = seeds in which XGBoost is higher.

| baseline | metric | XGB minus baseline | seeds won | p (cluster boot) | p (W) | outcome |
|---|---|---|---|---|---|---|
| iforest | AUROC | -0.000 | 4/5 | 0.905 | 0.625 | no significant difference |
| iforest | AUPRC | +0.006 | 4/5 | 0.395 | 0.625 | no significant difference |
| iforest | recall @1 % FPR | -1.7 pp | 2/5 | 0.055 | 0.312 | no significant difference |
| iforest | recall @0.1 % FPR | +5.2 pp | 3/5 | 0.025 | 0.438 | XGBoost better |
| iforest | held-out recall @1 % | -24.2 pp | 0/5 | 0.005 | 0.062 | BASELINE better |
| mahalanobis | AUROC | -0.000 | 4/5 | 0.815 | 0.625 | no significant difference |
| mahalanobis | AUPRC | +0.034 | 5/5 | 0.055 | 0.062 | no significant difference |
| mahalanobis | recall @1 % FPR | +1.4 pp | 4/5 | 0.545 | 0.125 | no significant difference |
| mahalanobis | recall @0.1 % FPR | +11.2 pp | 5/5 | 0.015 | 0.062 | XGBoost better |
| mahalanobis | held-out recall @1 % | -24.2 pp | 0/5 | 0.005 | 0.062 | BASELINE better |
| user_z | AUROC | +0.010 | 5/5 | 0.025 | 0.062 | XGBoost better |
| user_z | AUPRC | +0.173 | 5/5 | 0.005 | 0.062 | XGBoost better |
| user_z | recall @1 % FPR | +11.0 pp | 5/5 | 0.005 | 0.062 | XGBoost better |
| user_z | recall @0.1 % FPR | +34.1 pp | 5/5 | 0.005 | 0.062 | XGBoost better |
| user_z | held-out recall @1 % | -24.2 pp | 0/5 | 0.005 | 0.062 | BASELINE better |
| autoencoder | AUROC | +0.011 | 5/5 | 0.005 | 0.062 | XGBoost better |
| autoencoder | AUPRC | +0.059 | 5/5 | 0.005 | 0.062 | XGBoost better |
| autoencoder | recall @1 % FPR | +4.8 pp | 4/5 | 0.015 | 0.125 | XGBoost better |
| autoencoder | recall @0.1 % FPR | +10.0 pp | 5/5 | 0.005 | 0.062 | XGBoost better |
| autoencoder | held-out recall @1 % | -24.2 pp | 0/5 | 0.005 | 0.062 | BASELINE better |
| logistic | AUROC | +0.018 | 4/5 | 0.005 | 0.125 | XGBoost better |
| logistic | AUPRC | +0.002 | 4/5 | 0.635 | 0.625 | no significant difference |
| logistic | recall @1 % FPR | -0.8 pp | 3/5 | 0.595 | 0.812 | no significant difference |
| logistic | recall @0.1 % FPR | -2.5 pp | 0/5 | 0.225 | 0.125 | no significant difference |
| logistic | held-out recall @1 % | +70.5 pp | 5/5 | 0.005 | 0.062 | XGBoost better |
| tuned_rules | AUROC | +0.042 | 5/5 | 0.005 | 0.062 | XGBoost better |
| tuned_rules | AUPRC | +0.062 | 5/5 | 0.005 | 0.062 | XGBoost better |
| tuned_rules | recall @1 % FPR | +5.7 pp | 5/5 | 0.005 | 0.062 | XGBoost better |
| tuned_rules | recall @0.1 % FPR | +9.2 pp | 4/5 | 0.005 | 0.125 | XGBoost better |
| tuned_rules | held-out recall @1 % | +6.7 pp | 3/5 | 0.005 | 0.625 | XGBoost better |

## Where baselines win or XGBoost's advantage is not significant

- **iforest** beats XGBoost on held-out recall @1 % (-24.2 pp / -0.242 for XGBoost minus baseline).
- **mahalanobis** beats XGBoost on held-out recall @1 % (-24.2 pp / -0.242 for XGBoost minus baseline).
- **user_z** beats XGBoost on held-out recall @1 % (-24.2 pp / -0.242 for XGBoost minus baseline).
- **autoencoder** beats XGBoost on held-out recall @1 % (-24.2 pp / -0.242 for XGBoost minus baseline).

No significant difference (cluster-bootstrap p >= 0.05): iforest / AUROC; iforest / AUPRC; iforest / recall @1 % FPR; mahalanobis / AUROC; mahalanobis / AUPRC; mahalanobis / recall @1 % FPR; logistic / AUPRC; logistic / recall @1 % FPR; logistic / recall @0.1 % FPR.

## Table 5: feature-group ablation (XGBoost retrained without one group; mean over seeds [95 % CI])

Groups: **login_failure** (6: f5_logins, f5_login_failures, f5_fail_ratio, f1h_logins, f1h_login_failures, f1h_fail_ratio); **volume_export** (10: f5_ehr_reads, f5_export_kb, f5_requests, f5_distinct_endpoints_max, f5_internal_hosts_max, f1h_ehr_reads, f1h_export_kb, f1h_requests, f1h_distinct_endpoints_max, f1h_internal_hosts_max); **timing_shift** (4: hour_sin, hour_cos, is_weekend, offshift_score); **ip_context** (2: ip_reputation, is_internal_ip); **entity_baseline_ratios** (4: b24_reads_per_hour, b24_export_per_hour, ratio_reads_1h_vs_base, ratio_export_1h_vs_base); **cpu_memory** (3: f5_cpu_max, f5_mem_spike, f1h_cpu_mean)

| dropped group | AUROC | AUPRC | recall @1 % FPR | test FPR @1 % | recall @0.1 % FPR | held-out family recall @1 % | High-tier recall @1 % |
|---|---|---|---|---|---|---|---|
| (none, full model) | 0.996 [0.992, 0.999] | 0.964 [0.938, 0.982] | 96.4 [93.4, 98.7] | 1.3 [0.8, 2.0] | 91.3 [87.9, 94.3] | 75.8 [67.9, 82.4] | 96.0 [94.7, 97.3] |
| login_failure | 0.996 [0.992, 0.999] | 0.961 [0.936, 0.979] | 96.2 [93.1, 98.2] | 1.3 [0.7, 2.0] | 91.8 [88.1, 95.2] | 58.4 [50.6, 66.2] | 94.7 [92.7, 96.6] |
| volume_export | 0.990 [0.980, 0.997] | 0.922 [0.891, 0.952] | 94.8 [90.8, 98.1] | 1.5 [1.0, 2.2] | 88.5 [82.5, 93.5] | 90.0 [83.7, 96.3] | 90.5 [87.7, 94.1] |
| timing_shift | 0.994 [0.984, 0.999] | 0.953 [0.921, 0.975] | 94.7 [90.6, 97.4] | 0.8 [0.7, 0.9] | 89.5 [86.6, 92.5] | 69.6 [65.3, 72.7] | 95.4 [93.6, 97.4] |
| ip_context | 0.996 [0.991, 0.999] | 0.966 [0.939, 0.983] | 96.6 [93.4, 98.6] | 1.2 [0.7, 1.9] | 91.3 [87.7, 94.4] | 74.7 [66.1, 83.4] | 95.7 [94.6, 97.0] |
| entity_baseline_ratios | 0.997 [0.995, 0.999] | 0.969 [0.954, 0.981] | 97.8 [96.7, 98.9] | 1.6 [0.8, 2.4] | 92.6 [89.2, 95.0] | 69.8 [62.6, 77.1] | 95.2 [92.8, 97.0] |
| cpu_memory | 0.995 [0.989, 0.999] | 0.960 [0.928, 0.982] | 96.2 [93.1, 98.6] | 1.6 [0.7, 2.8] | 91.5 [88.3, 94.8] | 73.8 [65.2, 82.3] | 95.3 [93.7, 97.0] |

Full model minus ablated model (positive = the group helps):

| dropped group | metric | full minus ablated | seeds where group helps | p (cluster boot) | p (W) | outcome |
|---|---|---|---|---|---|---|
| login_failure | AUROC | +0.0004 | 4/5 | 0.055 | 0.312 | no significant effect |
| login_failure | AUPRC | +0.0030 | 4/5 | 0.005 | 0.125 | group helps |
| login_failure | recall @1 % FPR | +0.3 pp | 4/5 | 0.065 | 0.312 | no significant effect |
| login_failure | recall @0.1 % FPR | -0.4 pp | 1/5 | 0.335 | 0.625 | no significant effect |
| login_failure | held-out recall @1 % | +17.4 pp | 5/5 | 0.005 | 0.062 | group helps |
| volume_export | AUROC | +0.0060 | 5/5 | 0.015 | 0.062 | group helps |
| volume_export | AUPRC | +0.0418 | 5/5 | 0.005 | 0.062 | group helps |
| volume_export | recall @1 % FPR | +1.7 pp | 3/5 | 0.325 | 0.625 | no significant effect |
| volume_export | recall @0.1 % FPR | +2.8 pp | 4/5 | 0.135 | 0.188 | no significant effect |
| volume_export | held-out recall @1 % | -14.2 pp | 0/5 | 0.005 | 0.062 | group HURTS |
| timing_shift | AUROC | +0.0029 | 5/5 | 0.015 | 0.062 | group helps |
| timing_shift | AUPRC | +0.0116 | 5/5 | 0.005 | 0.062 | group helps |
| timing_shift | recall @1 % FPR | +1.7 pp | 4/5 | 0.005 | 0.125 | group helps |
| timing_shift | recall @0.1 % FPR | +1.8 pp | 4/5 | 0.005 | 0.125 | group helps |
| timing_shift | held-out recall @1 % | +6.3 pp | 4/5 | 0.005 | 0.312 | group helps |
| ip_context | AUROC | +0.0000 | 3/5 | 0.915 | 1.000 | no significant effect |
| ip_context | AUPRC | -0.0014 | 0/5 | 0.025 | 0.062 | group HURTS |
| ip_context | recall @1 % FPR | -0.1 pp | 2/5 | 0.255 | 0.438 | no significant effect |
| ip_context | recall @0.1 % FPR | +0.0 pp | 2/5 | 1.000 | 0.875 | no significant effect |
| ip_context | held-out recall @1 % | +1.1 pp | 3/5 | 0.175 | 0.812 | no significant effect |
| entity_baseline_ratios | AUROC | -0.0008 | 3/5 | 0.375 | 1.000 | no significant effect |
| entity_baseline_ratios | AUPRC | -0.0047 | 3/5 | 0.435 | 1.000 | no significant effect |
| entity_baseline_ratios | recall @1 % FPR | -1.4 pp | 2/5 | 0.075 | 0.312 | no significant effect |
| entity_baseline_ratios | recall @0.1 % FPR | -1.3 pp | 1/5 | 0.045 | 0.188 | group HURTS |
| entity_baseline_ratios | held-out recall @1 % | +6.0 pp | 5/5 | 0.005 | 0.062 | group helps |
| cpu_memory | AUROC | +0.0009 | 3/5 | 0.005 | 0.312 | group helps |
| cpu_memory | AUPRC | +0.0041 | 3/5 | 0.145 | 0.312 | no significant effect |
| cpu_memory | recall @1 % FPR | +0.2 pp | 3/5 | 0.395 | 0.812 | no significant effect |
| cpu_memory | recall @0.1 % FPR | -0.2 pp | 2/5 | 0.625 | 0.812 | no significant effect |
| cpu_memory | held-out recall @1 % | +2.0 pp | 3/5 | 0.025 | 0.375 | group helps |

## Honest caveats

- Simulated data: attacks and normal traffic come from `ml/simulate_events.py`; a supervised model trained on the same generators sees the same attack signatures at test time. Performance on real traffic is unknown. The only genuinely unseen family here is the held-out `credential_stuffing` (6 campaigns per seed at the default size).
- 5 seeds, and campaigns per family are few (about 6 to 18 per seed), so seed-level intervals are wide; seed-level Wilcoxon cannot reach p < 0.05 with 5 seeds. The within-seed cluster bootstrap resamples entities only and treats the simulator's design as fixed, so its p-values are optimistic about generalisation.
- Rows are entity-minutes, highly autocorrelated; FPR and recall are per row, not per alert or per campaign.
- The XGBoost here is one fixed configuration (not train.py's four-way selection) and its score is 1 - P(Low), so it ranks recon (tier Low) as normal by design; see the non-recon columns.
- The simulator's CPU baseline and re-login behaviour were changed shortly before this run; numbers are not comparable to earlier simulator versions.
- Thresholds at 0.1 % FPR rest on a few hundred validation normal rows per seed at most; test FPR may differ noticeably from the target.
- Wall time 27 minutes for 5 seeds.
