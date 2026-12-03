# RF vs XGBoost on the simulator: is the calibrated Random Forest really better?

## Verdict: no reliable difference. RF is nominally ahead on average, but the REPORT.md gap is mostly one seed.

- **Single-run result is an outlier, not an artefact of leakage.** Seed 0 reproduces evaluation/REPORT.md exactly (XGB 0.882 / RF 0.977 macro-F1, High precision 0.688 / 0.988). Over seven independent seeds the mean macro-F1 difference (RF minus XGB, cost policy) is +0.020, 95% CI [-0.011, +0.052] (RF better in 6 of 7 seeds, XGB better in seed 1). High precision difference +0.076, CI [-0.035, +0.188]. Seed 0 (+0.095) is the largest gap of any seed; the others are +0.006 to +0.020 except seed 1 (-0.010).
- **Where the seed-0 gap comes from.** In seed 0, XGB labels 71 of 72 rows of the two `ddos_mild` campaigns (true tier Medium) as High; RF labels them all Medium. Pooled over seeds, all 71 XGB High calls on `ddos_mild` come from that one seed, so this is a single decision-boundary miss between mild and severe DDoS (CPU 0.62-0.78 vs 0.82-1.0 in the simulator), on 2 campaigns, not a general weakness. The test period has only 12-20 campaigns per seed (about 6 High, 8 Medium in seed 0).
- **Campaign-level there is essentially no difference.** Detection (any row >= Medium): 114 campaigns pooled, XGB 0.842, RF 0.851, difference +0.009 CI [0.000, +0.026]; all 56 true-High campaigns are flagged by both; majority-tier correct 0.912 vs 0.921 (CI [-0.035, +0.053]). The cluster bootstrap (campaign/entity as unit) of the pooled macro-F1 difference is +0.020 CI [+0.003, +0.044] under the cost policy but +0.017 CI [-0.000, +0.041] under argmax, so it is borderline and depends on the policy; it also treats seeds as pooled data and ignores seed-to-seed variance (the seed-level CI includes 0).
- **Held-out family `credential_stuffing`:** both detect 42 of 42 campaigns (cost policy); row-level detection is low for both (XGB 0.37, RF 0.46, CIs overlap). No difference.
- **Calibration and policy are not the cause.** Raw (uncalibrated) probabilities give the same picture (macro-F1 0.949 vs 0.967 cost; 0.956 vs 0.970 argmax). Switching argmax to the cost policy changes macro-F1 by -0.001 (XGB) and +0.005 (RF), far smaller than the model gap; the cost policy increases High recall slightly and lowers High precision. Probability quality is similar: log-loss 0.010 vs 0.005, ECE 0.001 both (CIs overlap); RF has somewhat higher average precision for High/Medium (0.969 vs 0.924, 0.977 vs 0.942), again not significant. One caveat on XGB: its early stopping, configuration choice and isotonic calibration all use the same validation period, which hurts its average precision for Medium in seed 0 (0.995 raw vs 0.731 calibrated); RF's validation use is only calibration.
- **User identity is not what RF exploits.** With users disjoint across train/val/test (any time), the macro-F1 gap stays +0.023 CI [-0.047, +0.093] (pooled bootstrap +0.006 CI [-0.005, +0.021]); with users disjoint and test strictly after training it is +0.006 (cost) / -0.010 (argmax), CIs include 0 (these test sets often have no Medium rows, so macro-F1 uses the classes present). Removing the IP features or the per-entity baseline features (only seeds 0 and 4 run) does not change the ordering (+0.04), but two seeds say little.
- **No leakage found** (seed 0, temporal split): no label column among the features; 0 exact duplicate feature vectors between test and train/val; attack rows are not near-duplicates of training rows (median nearest distance 1.94 vs 0.57 for normal rows; only brute_force_slow, a long within-test campaign, has close neighbours); features are strictly backward-looking (recomputing on a truncated event stream gives identical earlier rows); only 0-2 test campaigns per seed straddle the train/test boundary and dropping them does not change the result; no single feature reads the label (best one-feature depth-3 tree reaches macro-F1 0.70). Neither model leans on a label proxy: top features are request/login/export volume, CPU and off-shift score; IP features rank low.
- **Caveats on the experiment itself.** (a) Seed 2's temporal run failed: the validation period contains no Medium rows (counts 51,204 / 0 / 430), so `CalibratedClassifierCV` crashes, exactly as `ml/train.py` would on that data; the main table therefore has 7 seeds (0,1,3-7). The same fragility exists in train.py. (b) Only 12-20 test campaigns per seed, so every CI is wide; t-based CIs on 7 seeds can exceed 1.0 for bounded metrics and should be read loosely. (c) Ablations ran for seeds 0 and 4 only (no_time not run); ud_temporal ran on 8 seeds with the test taken over the last 30% of time, a deviation from the 15% temporal test. (d) Feature importances in section 6 are averaged over seeds, permutation importance on seeds 0 and 1 only. (e) The simulator author wrote both normal behaviour and attacks; nothing here says anything about real traffic.
- **Practical reading.** The data support "RF is at least as good as XGB, possibly slightly better, especially at keeping High precision up", not "RF is much better". `rf_calibrated` in models/decision_policy.json is a defensible choice, but train.py's validation-macro-F1 rule picks RF in only 5 of 7 seeds, and the choice is not stable.

---

Generated by `ml/experiments/rf_vs_xgb.py` (seeds [0, 1, 3, 4, 5, 6, 7]; each seed is a new 14-day / 120-user simulation, a new model seed and the same train.py recipe). Synthetic data only.

## 1. Main comparison: temporal 70/15/15 split, calibrated models, test period without the held-out family

### temporal (seeds [0, 1, 3, 4, 5, 6, 7])

| Metric | Policy | XGBoost mean [95% CI] | RF mean [95% CI] | RF minus XGB mean [95% CI] | RF better / XGB better / tie (seeds) |
|---|---|---|---|---|---|
| macro_f1 | cost | 0.954 [0.920, 0.987] | 0.974 [0.952, 0.997] | 0.020 [-0.011, 0.052] | 6 / 1 / 0 |
| high_precision | cost | 0.879 [0.787, 0.971] | 0.955 [0.891, 1.020] | 0.076 [-0.035, 0.188] | 5 / 1 / 1 |
| high_recall | cost | 0.966 [0.933, 1.000] | 0.966 [0.935, 0.996] | -0.001 [-0.017, 0.016] | 2 / 2 / 3 |
| medium_precision | cost | 0.965 [0.917, 1.013] | 0.973 [0.926, 1.019] | 0.008 [-0.013, 0.028] | 4 / 2 / 1 |
| medium_recall | cost | 0.934 [0.841, 1.026] | 0.957 [0.921, 0.993] | 0.024 [-0.042, 0.089] | 3 / 3 / 1 |
| macro_f1 | argmax | 0.955 [0.918, 0.991] | 0.969 [0.948, 0.990] | 0.014 [-0.017, 0.046] | 4 / 2 / 1 |
| high_precision | argmax | 0.919 [0.822, 1.015] | 0.992 [0.984, 0.999] | 0.073 [-0.026, 0.172] | 5 / 1 / 1 |
| high_recall | argmax | 0.957 [0.924, 0.990] | 0.948 [0.907, 0.990] | -0.009 [-0.030, 0.012] | 2 / 4 / 1 |
| medium_precision | argmax | 0.975 [0.932, 1.017] | 0.979 [0.942, 1.016] | 0.005 [-0.003, 0.013] | 3 / 1 / 3 |
| medium_recall | argmax | 0.900 [0.787, 1.013] | 0.911 [0.799, 1.023] | 0.011 [-0.046, 0.068] | 3 / 3 / 1 |

Per seed (cost policy, calibrated):

| Seed | Test tiers L/M/H | Test campaigns | XGB macro-F1 | RF macro-F1 | XGB High P | RF High P | XGB High R | RF High R | XGB cfg | val F1 XGB / RF | train.py would pick |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 0 | 48601/526/167 | 18 | 0.882 | 0.977 | 0.688 | 0.988 | 0.988 | 0.988 | unweighted_d6 | 0.989 / 1.000 | rf_calibrated |
| 1 | 50463/391/253 | 20 | 0.933 | 0.922 | 0.872 | 0.799 | 0.913 | 0.941 | unweighted_d6 | 0.560 / 0.865 | rf_calibrated |
| 3 | 51181/680/175 | 16 | 0.977 | 0.991 | 0.884 | 0.988 | 1.000 | 0.977 | balanced_d6 | 0.998 / 0.999 | rf_calibrated |
| 4 | 54381/534/159 | 16 | 0.969 | 0.979 | 0.993 | 0.993 | 0.931 | 0.931 | balanced_d8 | 0.968 / 0.955 | xgb_calibrated |
| 5 | 51640/628/87 | 15 | 0.988 | 0.994 | 0.945 | 0.967 | 0.989 | 1.000 | balanced_d6 | 0.984 / 0.977 | xgb_calibrated |
| 6 | 52856/375/182 | 17 | 0.966 | 0.973 | 0.935 | 0.977 | 0.945 | 0.923 | unweighted_d8 | 0.988 / 0.993 | rf_calibrated |
| 7 | 52860/172/158 | 12 | 0.962 | 0.983 | 0.836 | 0.975 | 1.000 | 1.000 | balanced_d6 | 0.657 / 0.658 | rf_calibrated |

## 2. Campaign-level evidence

Cluster bootstrap (2000 draws): the unit is a campaign (attack rows) or an entity (normal rows), resampled with all its rows, pooled over all seeds. Confusion counts are pooled over seeds, so these are pooled, not seed-averaged, figures.

| Statistic | Policy | XGB | RF | RF minus XGB | 95% cluster-bootstrap CI of the difference |
|---|---|---|---|---|---|
| macro_f1 (pooled, 976 clusters) | cost | 0.953 | 0.972 | +0.020 | [+0.003, +0.044] |
| high_precision (pooled, 976 clusters) | cost | 0.862 | 0.937 | +0.075 | [-0.004, +0.165] |
| high_recall (pooled, 976 clusters) | cost | 0.961 | 0.961 | +0.000 | [-0.012, +0.014] |
| macro_f1 (pooled, 976 clusters) | argmax | 0.958 | 0.975 | +0.017 | [-0.000, +0.041] |
| high_precision (pooled, 976 clusters) | argmax | 0.901 | 0.993 | +0.091 | [+0.019, +0.184] |
| high_recall (pooled, 976 clusters) | argmax | 0.953 | 0.941 | -0.012 | [-0.047, +0.015] |

Per seed, cluster bootstrap of the single-seed difference (cost policy, 1000 draws):

| Seed | clusters | macro-F1 XGB / RF | diff | 95% CI | High P diff | 95% CI |
|---|---|---|---|---|---|---|
| 0 | 140 | 0.882 / 0.977 | +0.095 | [+0.004, +0.317] | +0.301 | [+0.005, +0.681] |
| 1 | 144 | 0.933 / 0.922 | -0.010 | [-0.046, +0.019] | -0.073 | [-0.250, +0.060] |
| 3 | 140 | 0.977 / 0.991 | +0.014 | [-0.000, +0.057] | +0.105 | [+0.031, +0.317] |
| 4 | 147 | 0.969 / 0.979 | +0.010 | [-0.002, +0.046] | +0.000 | [-0.027, +0.024] |
| 5 | 128 | 0.988 / 0.994 | +0.006 | [-0.002, +0.032] | +0.022 | [-0.020, +0.108] |
| 6 | 144 | 0.966 / 0.973 | +0.007 | [-0.004, +0.082] | +0.042 | [+0.011, +0.119] |
| 7 | 133 | 0.962 / 0.983 | +0.020 | [-0.037, +0.118] | +0.139 | [+0.012, +0.463] |

Campaign-level detection (a campaign counts as detected if any of its rows is predicted Medium or High; cost policy; 114 campaigns pooled over seeds, bootstrap over campaigns):

| Measure | Campaigns | XGB | RF | RF minus XGB | 95% CI |
|---|---|---|---|---|---|
| detected|all | 114 | 0.842 | 0.851 | +0.009 | [+0.000, +0.026] |
| detected|true_high | 56 | 1.000 | 1.000 | +0.000 | [+0.000, +0.000] |
| detected|true_medium | 41 | 0.927 | 0.951 | +0.024 | [+0.000, +0.073] |
| detected|true_low_attack | 17 | 0.118 | 0.118 | +0.000 | [+0.000, +0.000] |
| high_flagged|all | 114 | 0.553 | 0.526 | -0.026 | [-0.070, +0.018] |
| high_flagged|true_high | 56 | 1.000 | 1.000 | +0.000 | [+0.000, +0.000] |
| high_flagged|true_medium | 41 | 0.146 | 0.073 | -0.073 | [-0.195, +0.049] |
| high_flagged|true_low_attack | 17 | 0.059 | 0.059 | +0.000 | [+0.000, +0.000] |
| majority_tier_correct|all | 114 | 0.912 | 0.921 | +0.009 | [-0.035, +0.053] |
| majority_tier_correct|true_high | 56 | 0.982 | 0.964 | -0.018 | [-0.054, +0.000] |
| majority_tier_correct|true_medium | 41 | 0.829 | 0.878 | +0.049 | [-0.073, +0.171] |
| majority_tier_correct|true_low_attack | 17 | 0.882 | 0.882 | +0.000 | [+0.000, +0.000] |

Per attack family, pooled over seeds (cost policy). Predicted-tier counts are rows as [Low, Medium, High]; the true tier is in brackets.

| Family (true tier) | Campaigns | Rows | XGB campaigns detected | RF campaigns detected | XGB predicted rows | RF predicted rows |
|---|---|---|---|---|---|---|
| brute_force (2) | 26 | 332 | 26 | 26 | [0, 11, 321] | [0, 1, 331] |
| brute_force_slow (1) | 15 | 2,485 | 15 | 15 | [0, 2482, 3] | [0, 2482, 3] |
| ddos_mild (1) | 11 | 449 | 11 | 11 | [0, 378, 71] | [0, 449, 0] |
| ddos_severe (2) | 3 | 154 | 3 | 3 | [0, 0, 154] | [0, 0, 154] |
| exfiltration (2) | 13 | 457 | 13 | 13 | [1, 0, 456] | [3, 0, 454] |
| exfiltration_slow (2) | 9 | 112 | 9 | 9 | [20, 0, 92] | [26, 0, 86] |
| insider_offhours (1) | 15 | 372 | 12 | 13 | [139, 230, 3] | [114, 254, 4] |
| normal (0) | 0 | 361,642 | - | - | [361442, 88, 112] | [361502, 52, 88] |
| ransomware (2) | 5 | 81 | 5 | 5 | [1, 0, 80] | [1, 0, 80] |
| recon (0) | 17 | 385 | 2 | 2 | [344, 17, 24] | [341, 33, 11] |

## 3. Held-out family `credential_stuffing` (never in training or validation; all rows of the family, any period)

| System | Row detection (>= Medium) | Row High | Campaign detection | Campaign flagged High |
|---|---|---|---|---|
| xgb_cal|cost | 0.366 [0.228, 0.504] | 0.159 [0.056, 0.262] | 1.000 [1.000, 1.000] | 0.857 [0.692, 1.022] |
| rf_cal|cost | 0.459 [0.166, 0.753] | 0.098 [0.049, 0.146] | 1.000 [1.000, 1.000] | 0.905 [0.730, 1.080] |
| xgb_cal|argmax | 0.291 [0.141, 0.441] | 0.133 [0.038, 0.227] | 1.000 [1.000, 1.000] | 0.857 [0.692, 1.022] |
| rf_cal|argmax | 0.333 [0.014, 0.651] | 0.080 [0.022, 0.139] | 0.857 [0.570, 1.145] | 0.714 [0.361, 1.067] |

Pooled campaign detection of the unseen family: XGB 1.000, RF 1.000 (42 campaigns).

## 4. Probability quality and where the difference comes from

Probability metrics on the test period (mean [95% CI] over seeds). Lower is better for log-loss, ECE, Brier; higher for AP and AUC.

| Metric | XGB calibrated | RF calibrated | RF minus XGB (calibrated) | XGB raw | RF raw |
|---|---|---|---|---|---|
| logloss | 0.010 [-0.003, 0.023] | 0.005 [0.001, 0.009] | -0.004 [-0.014, 0.006] | 0.004 [-0.000, 0.008] | 0.004 [0.002, 0.007] |
| ece | 0.001 [0.000, 0.002] | 0.001 [0.000, 0.001] | -0.000 [-0.001, 0.000] | 0.001 [0.000, 0.001] | 0.001 [0.001, 0.002] |
| brier | 0.002 [0.000, 0.004] | 0.001 [0.000, 0.002] | -0.001 [-0.002, 0.001] | 0.002 [-0.000, 0.004] | 0.002 [0.001, 0.002] |
| ap_high | 0.924 [0.817, 1.030] | 0.969 [0.939, 0.999] | 0.046 [-0.069, 0.160] | 0.966 [0.936, 0.996] | 0.976 [0.950, 1.003] |
| ap_medium | 0.942 [0.853, 1.031] | 0.977 [0.953, 1.001] | 0.035 [-0.034, 0.103] | 0.990 [0.973, 1.007] | 0.995 [0.987, 1.003] |
| auc_high | 0.989 [0.976, 1.002] | 0.988 [0.975, 1.002] | -0.001 [-0.004, 0.002] | 0.992 [0.982, 1.002] | 0.992 [0.982, 1.002] |
| auc_medium | 0.974 [0.928, 1.021] | 0.990 [0.977, 1.002] | 0.015 [-0.020, 0.051] | 1.000 [1.000, 1.000] | 1.000 [0.999, 1.001] |

Policy versus probabilities (macro-F1, mean over seeds): calibrated vs raw probabilities, argmax vs cost policy. All four cells use the same trained models.

| Probabilities | Policy | XGB macro-F1 | RF macro-F1 | RF minus XGB | High P XGB | High P RF |
|---|---|---|---|---|---|---|
| calibrated | argmax | 0.955 | 0.969 | 0.014 [-0.017, 0.046] | 0.919 | 0.992 |
| calibrated | cost | 0.954 | 0.974 | 0.020 [-0.011, 0.052] | 0.879 | 0.955 |
| raw (uncalibrated) | argmax | 0.956 | 0.970 | 0.014 [-0.026, 0.055] | 0.910 | 0.997 |
| raw (uncalibrated) | cost | 0.949 | 0.967 | 0.019 [-0.015, 0.052] | 0.851 | 0.909 |

Test restricted to campaigns that do not straddle the train/val-to-test boundary (cost policy / argmax, calibrated):

| System | macro-F1 | High P | High R |
|---|---|---|---|
| xgb_cal|cost | 0.955 [0.921, 0.989] | 0.876 [0.784, 0.969] | 0.974 [0.946, 1.003] |
| rf_cal|cost | 0.976 [0.953, 0.998] | 0.955 [0.891, 1.019] | 0.976 [0.956, 0.997] |
| xgb_cal|argmax | 0.956 [0.919, 0.993] | 0.917 [0.820, 1.014] | 0.965 [0.936, 0.995] |
| rf_cal|argmax | 0.971 [0.949, 0.993] | 0.991 [0.984, 0.999] | 0.959 [0.919, 0.998] |

Boundary-straddling test campaigns per seed: [1, 0, 2, 1, 0, 2, 0].

## 5. Splits that remove user identity, and feature-group ablations

### User-disjoint AND test after all training data (ud_temporal: units split 70/15/15; train = train units, train period; val = val units, pre-test; test = test units, last 30 % of time) (seeds [0, 1, 2, 3, 4, 5, 6, 7])

| Metric | Policy | XGBoost mean [95% CI] | RF mean [95% CI] | RF minus XGB mean [95% CI] | RF better / XGB better / tie (seeds) |
|---|---|---|---|---|---|
| macro_f1 | cost | 0.920 [0.840, 0.999] | 0.925 [0.830, 1.020] | 0.006 [-0.039, 0.050] | 5 / 3 / 0 |
| high_precision | cost | 0.927 [0.838, 1.015] | 0.976 [0.944, 1.007] | 0.049 [-0.051, 0.148] | 5 / 2 / 1 |
| high_recall | cost | 0.980 [0.952, 1.009] | 0.999 [0.996, 1.002] | 0.019 [-0.010, 0.048] | 3 / 0 / 5 |
| medium_precision | cost | 0.404 [-0.008, 0.815] | 0.377 [-0.046, 0.800] | -0.027 [-0.089, 0.036] | 0 / 2 / 6 |
| medium_recall | cost | 0.324 [-0.017, 0.666] | 0.270 [-0.061, 0.600] | -0.055 [-0.188, 0.079] | 2 / 2 / 4 |
| macro_f1 | argmax | 0.930 [0.861, 0.999] | 0.921 [0.819, 1.022] | -0.010 [-0.055, 0.035] | 4 / 2 / 2 |
| high_precision | argmax | 0.964 [0.894, 1.035] | 0.989 [0.962, 1.016] | 0.024 [-0.055, 0.104] | 3 / 1 / 4 |
| high_recall | argmax | 0.980 [0.952, 1.009] | 0.990 [0.979, 1.001] | 0.010 [-0.023, 0.042] | 2 / 1 / 5 |
| medium_precision | argmax | 0.412 [-0.001, 0.824] | 0.372 [-0.057, 0.802] | -0.039 [-0.132, 0.053] | 0 / 2 / 6 |
| medium_recall | argmax | 0.319 [-0.010, 0.648] | 0.241 [-0.080, 0.562] | -0.078 [-0.241, 0.085] | 1 / 2 / 5 |

Pooled cluster bootstrap, cost policy: macro-F1 XGB 0.934, RF 0.940, diff +0.006 CI [-0.072, +0.072]; test tier counts per seed: s0 [15744, 0, 48]; s1 [18584, 85, 109]; s2 [18483, 68, 72]; s3 [14527, 0, 12]; s4 [12800, 9, 137]; s5 [18257, 249, 48]; s6 [21340, 0, 10]; s7 [12091, 0, 28]

### User-disjoint, any time (ud_random: units split 70/15/15 over the whole period) (seeds [0, 1, 2, 3, 4, 5, 6, 7])

| Metric | Policy | XGBoost mean [95% CI] | RF mean [95% CI] | RF minus XGB mean [95% CI] | RF better / XGB better / tie (seeds) |
|---|---|---|---|---|---|
| macro_f1 | cost | 0.940 [0.865, 1.015] | 0.963 [0.929, 0.997] | 0.023 [-0.047, 0.093] | 6 / 2 / 0 |
| high_precision | cost | 0.962 [0.923, 1.001] | 0.980 [0.967, 0.993] | 0.018 [-0.024, 0.061] | 4 / 3 / 1 |
| high_recall | cost | 0.974 [0.949, 0.999] | 0.985 [0.969, 1.001] | 0.011 [0.001, 0.021] | 6 / 1 / 1 |
| medium_precision | cost | 0.867 [0.691, 1.042] | 0.923 [0.844, 1.002] | 0.057 [-0.045, 0.158] | 5 / 3 / 0 |
| medium_recall | cost | 0.861 [0.632, 1.089] | 0.913 [0.777, 1.049] | 0.052 [-0.195, 0.300] | 3 / 1 / 4 |
| macro_f1 | argmax | 0.935 [0.852, 1.019] | 0.963 [0.925, 1.001] | 0.027 [-0.045, 0.100] | 4 / 4 / 0 |
| high_precision | argmax | 0.975 [0.943, 1.007] | 0.986 [0.975, 0.997] | 0.011 [-0.023, 0.046] | 3 / 2 / 3 |
| high_recall | argmax | 0.938 [0.863, 1.013] | 0.974 [0.950, 0.998] | 0.036 [-0.037, 0.110] | 5 / 1 / 2 |
| medium_precision | argmax | 0.870 [0.681, 1.060] | 0.956 [0.893, 1.019] | 0.086 [-0.044, 0.215] | 5 / 2 / 1 |
| medium_recall | argmax | 0.855 [0.596, 1.113] | 0.879 [0.734, 1.024] | 0.024 [-0.200, 0.248] | 2 / 4 / 2 |

Pooled cluster bootstrap, cost policy: macro-F1 XGB 0.976, RF 0.982, diff +0.006 CI [-0.005, +0.021]; test tier counts per seed: s0 [52577, 150, 326]; s1 [59368, 550, 231]; s2 [60485, 109, 137]; s3 [50805, 199, 217]; s4 [44875, 62, 237]; s5 [62928, 446, 378]; s6 [71187, 33, 76]; s7 [41155, 630, 154]

### Temporal split, ip_reputation and is_internal_ip removed (seeds [0, 4])

| Metric | Policy | XGBoost mean [95% CI] | RF mean [95% CI] | RF minus XGB mean [95% CI] | RF better / XGB better / tie (seeds) |
|---|---|---|---|---|---|
| macro_f1 | cost | 0.933 [0.469, 1.397] | 0.974 [0.942, 1.007] | 0.041 [-0.455, 0.537] | 2 / 0 / 0 |
| high_precision | cost | 0.847 [-1.011, 2.705] | 0.994 [0.918, 1.070] | 0.147 [-1.635, 1.929] | 2 / 0 / 0 |
| high_recall | cost | 0.956 [0.631, 1.282] | 0.966 [0.604, 1.327] | 0.009 [-0.027, 0.045] | 2 / 0 / 0 |
| medium_precision | cost | 0.951 [0.329, 1.573] | 0.950 [0.318, 1.582] | -0.001 [-0.010, 0.009] | 0 / 1 / 1 |
| medium_recall | cost | 0.887 [-0.550, 2.324] | 0.943 [0.218, 1.668] | 0.056 [-0.657, 0.769] | 1 / 0 / 1 |
| macro_f1 | argmax | 0.938 [0.530, 1.347] | 0.971 [0.918, 1.025] | 0.033 [-0.322, 0.388] | 2 / 0 / 0 |
| high_precision | argmax | 0.862 [-0.805, 2.529] | 0.994 [0.918, 1.070] | 0.132 [-1.459, 1.723] | 2 / 0 / 0 |
| high_recall | argmax | 0.953 [0.666, 1.241] | 0.956 [0.553, 1.360] | 0.003 [-0.113, 0.119] | 1 / 1 / 0 |
| medium_precision | argmax | 0.953 [0.360, 1.547] | 0.968 [0.556, 1.379] | 0.014 [-0.167, 0.196] | 1 / 0 / 1 |
| medium_recall | argmax | 0.895 [-0.433, 2.224] | 0.921 [-0.081, 1.924] | 0.026 [-0.300, 0.352] | 1 / 0 / 1 |

Pooled cluster bootstrap, cost policy: macro-F1 XGB 0.931, RF 0.974, diff +0.043 CI [-0.002, +0.117]; test tier counts per seed: s0 [48601, 526, 167]; s4 [54381, 534, 159]

### Temporal split, the four per-entity 24 h baseline features removed (b24_*, ratio_*) (seeds [0, 4])

| Metric | Policy | XGBoost mean [95% CI] | RF mean [95% CI] | RF minus XGB mean [95% CI] | RF better / XGB better / tie (seeds) |
|---|---|---|---|---|---|
| macro_f1 | cost | 0.931 [0.305, 1.557] | 0.974 [0.886, 1.062] | 0.043 [-0.495, 0.582] | 2 / 0 / 0 |
| high_precision | cost | 0.832 [-1.053, 2.716] | 0.981 [0.891, 1.070] | 0.149 [-1.825, 2.123] | 1 / 1 / 0 |
| high_recall | cost | 0.953 [0.588, 1.319] | 0.947 [0.736, 1.159] | -0.006 [-0.160, 0.148] | 1 / 1 / 0 |
| medium_precision | cost | 0.990 [0.862, 1.118] | 0.993 [0.899, 1.086] | 0.003 [-0.032, 0.037] | 1 / 0 / 1 |
| medium_recall | cost | 0.862 [-0.889, 2.613] | 0.933 [0.075, 1.790] | 0.070 [-0.823, 0.964] | 1 / 0 / 1 |
| macro_f1 | argmax | 0.932 [0.294, 1.569] | 0.971 [0.876, 1.067] | 0.040 [-0.502, 0.581] | 1 / 1 / 0 |
| high_precision | argmax | 0.833 [-1.033, 2.700] | 0.987 [0.978, 0.996] | 0.154 [-1.722, 2.030] | 2 / 0 / 0 |
| high_recall | argmax | 0.953 [0.588, 1.319] | 0.935 [0.564, 1.306] | -0.018 [-0.024, -0.013] | 0 / 2 / 0 |
| medium_precision | argmax | 0.994 [0.924, 1.065] | 0.993 [0.899, 1.086] | -0.002 [-0.025, 0.021] | 0 / 1 / 1 |
| medium_recall | argmax | 0.860 [-0.915, 2.636] | 0.923 [-0.055, 1.901] | 0.063 [-0.734, 0.860] | 1 / 0 / 1 |

Pooled cluster bootstrap, cost policy: macro-F1 XGB 0.930, RF 0.975, diff +0.045 CI [-0.002, +0.124]; test tier counts per seed: s0 [48601, 526, 167]; s4 [54381, 534, 159]

## 6. Feature importances (mean over seeds)

| Rank | XGB gain | share | RF impurity | share |
|---|---|---|---|---|
| 1 | f1h_login_failures | 0.276 | f5_requests | 0.124 |
| 2 | f5_login_failures | 0.249 | offshift_score | 0.121 |
| 3 | offshift_score | 0.098 | f1h_requests | 0.066 |
| 4 | f5_internal_hosts_max | 0.085 | b24_export_per_hour | 0.054 |
| 5 | f5_fail_ratio | 0.055 | b24_reads_per_hour | 0.054 |
| 6 | f5_mem_spike | 0.054 | f5_export_kb | 0.051 |
| 7 | f5_requests | 0.048 | f1h_cpu_mean | 0.051 |
| 8 | f5_logins | 0.023 | f5_cpu_max | 0.044 |
| 9 | f1h_logins | 0.018 | f1h_export_kb | 0.039 |
| 10 | f1h_distinct_endpoints_max | 0.017 | f5_mem_spike | 0.036 |

Permutation importance on the test period (drop in macro-F1 when one column is shuffled; seeds [0, 1]; baseline XGB 0.907, RF 0.950):

| Rank | XGB feature | drop | RF feature | drop |
|---|---|---|---|---|
| 1 | f5_requests | 0.148 | f5_export_kb | 0.097 |
| 2 | f1h_cpu_mean | 0.116 | f5_requests | 0.094 |
| 3 | offshift_score | 0.073 | f1h_login_failures | 0.044 |
| 4 | f5_logins | 0.066 | f5_login_failures | 0.044 |
| 5 | f5_login_failures | 0.065 | offshift_score | 0.035 |
| 6 | f1h_login_failures | 0.042 | ratio_export_1h_vs_base | 0.025 |
| 7 | f5_export_kb | 0.038 | ratio_reads_1h_vs_base | 0.021 |
| 8 | b24_reads_per_hour | 0.036 | b24_reads_per_hour | 0.021 |

## 7. Leakage checks (seed 0, temporal split)

- Label columns among the features: none.
- Exact duplicate feature vectors: 0 of 49,294 test rows (attack rows: 0 of 693) also occur in train/val.
- Near duplicates (nearest training row in standardised feature space): attack-row median distance 1.94 vs 0.57 for normal rows; attack rows closer than 0.5: 122 of 693 ({'brute_force': 0, 'brute_force_slow': 120, 'ddos_mild': 0, 'ddos_severe': 0, 'exfiltration': 0, 'exfiltration_slow': 2, 'insider_offhours': 0, 'ransomware': 0}); 1-NN label agreement on attack rows 0.867.
- Future information: features recomputed from the event stream cut at 2025-03-12 00:00:00+00:00 match the full-table features on all 219,276 earlier rows (max abs difference 0.0).
- Campaigns that straddle the train/val-to-test boundary: 1 of 18 test campaigns (3 test rows of 693 attack rows).
- Entities (user@ip) of test attack rows already present in training: 175 of 693 rows ({'brute_force': [0, 9], 'brute_force_slow': [0, 344], 'ddos_mild': [0, 72], 'ddos_severe': [0, 50], 'exfiltration': [31, 71], 'exfiltration_slow': [0, 3], 'insider_offhours': [110, 110], 'ransomware': [34, 34]} as [seen, total] by family).
- Test campaigns per tier (seed 0): {'Low': 4, 'Medium': 8, 'High': 6}; per family: {'brute_force': 1, 'brute_force_slow': 2, 'ddos_mild': 2, 'ddos_severe': 1, 'exfiltration': 2, 'exfiltration_slow': 1, 'insider_offhours': 4, 'ransomware': 1, 'recon': 4}.

Best single-feature depth-3 trees (macro-F1 on test, seed 0): f5_internal_hosts_max 0.697, f1h_internal_hosts_max 0.697, ratio_export_1h_vs_base 0.658, f1h_login_failures 0.617, f5_login_failures 0.605.

