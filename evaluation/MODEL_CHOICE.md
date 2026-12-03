# Model choice: RF, XGBoost, their average, or a rule?

## Verdict: do not deploy the average. The deployed model stays `rf_calibrated`; fix it as the rule instead of picking per run.

- **Plain 0.5/0.5 average: not at least as good as RF.** Macro-F1 0.958 vs RF 0.974 (paired -0.016, RF better in 6 of 8 seeds); High precision 0.881 vs 0.952. It is indistinguishable from XGBoost (-0.0003): where XGBoost is wrong with confident probabilities (seed 0: 71 `ddos_mild` rows called High), the average inherits the error. Variance is not lower (sd 0.036, XGBoost 0.035, RF 0.022). It does improve log-loss over XGBoost (0.0048 vs 0.0087) but only to the RF level.
- **Weighted average (RF weight chosen on validation, grid 0..1 step 0.1): a tie with RF, not a win.** Every paired difference to RF is inside noise (macro-F1 +0.0013, High precision +0.0029, Medium precision -0.0030, campaign detection -0.0063 = 1 campaign of 131). Its seed-to-seed sd is lower (macro-F1 0.016 vs 0.022; High precision 0.038 vs 0.065) and the worst seed is better (0.939 vs 0.922), but with 8 seeds and CIs that all include 0 that is not evidence, and the chosen weight swings between 0.1 and 0.9 across seeds (it inherits the instability of the validation split). It would add a second pickle, a tuned parameter and a scorer change for no measurable gain, so it was not implemented.
- **Stability of the current rule.** Validation macro-F1 picked the model that was better on test in only 4 of 8 seeds (coin-flip level; correlation of the validation gap with the test gap -0.27). Its mean cost against always taking the better model is 0.0049 macro-F1, and it is slightly worse than RF always (-0.0020).
- **Proposed stable rule: deploy `rf_calibrated` always** (a fixed choice in `ml/train.py`, still training and reporting XGBoost). Reason: RF is nominally ahead (macro-F1 +0.016 [-0.012, +0.045], better in 6 of 8), has lower variance than XGBoost (sd 0.022 vs 0.035), the better log-loss and no per-run lottery. It is a prior, not a proven difference. The weighted average is the runner-up if a later study on more seeds or real traffic shows it beats RF. `ml/train.py` was NOT changed and nothing was retrained; the live model is unchanged.

## Protocol

As `evaluation/RF_VS_XGB.md`: `ml/experiments/rf_vs_xgb.py`'s data, split (temporal 70/15/15), model fitting (train.py recipe), cost policy, held-out `credential_stuffing`; seeds 0-7 (each a new 14-day, 120-user simulation and model seed). Code: `ml/experiments/ensemble_avg.py`. Seed 2's validation period has no Medium rows; it is included, using `train._calibrate`'s uncalibrated fallback for both models. A stacked model was not tried: a meta-learner needs data the isotonic calibration has not already used, and the 15 % validation period has 0-300 Medium rows.

## Results (mean over 8 seeds; sd across seeds in brackets; cost policy)

| Metric | RF | XGBoost | Average | Weighted avg | train.py rule (val pick) |
|---|---|---|---|---|---|
| Macro-F1 | 0.974 (sd 0.022) | 0.958 (sd 0.035) | 0.958 (sd 0.036) | 0.976 (sd 0.016) | 0.972 (sd 0.021) |
| High precision | 0.952 (sd 0.065) | 0.892 (sd 0.099) | 0.881 (sd 0.102) | 0.955 (sd 0.038) | 0.949 (sd 0.065) |
| High recall | 0.970 (sd 0.033) | 0.971 (sd 0.035) | 0.975 (sd 0.029) | 0.974 (sd 0.029) | 0.969 (sd 0.032) |
| Medium precision | 0.976 (sd 0.047) | 0.967 (sd 0.048) | 0.971 (sd 0.045) | 0.973 (sd 0.042) | 0.969 (sd 0.054) |
| Medium recall | 0.953 (sd 0.038) | 0.937 (sd 0.093) | 0.938 (sd 0.090) | 0.955 (sd 0.041) | 0.953 (sd 0.038) |
| Campaign detection (any row >= Medium) | 0.848 (sd 0.088) | 0.842 (sd 0.077) | 0.848 (sd 0.088) | 0.842 (sd 0.077) | 0.848 (sd 0.088) |
| Held-out family campaign detection | 1.000 (sd 0.000) | 1.000 (sd 0.000) | 1.000 (sd 0.000) | 1.000 (sd 0.000) | 1.000 (sd 0.000) |
| Log-loss | 0.0050 (sd 0.0039) | 0.0087 (sd 0.0134) | 0.0048 (sd 0.0043) | 0.0047 (sd 0.0041) | 0.0050 (sd 0.0039) |
| ECE | 0.0007 (sd 0.0005) | 0.0009 (sd 0.0010) | 0.0007 (sd 0.0006) | 0.0006 (sd 0.0005) | 0.0007 (sd 0.0005) |

Pooled campaign detection (131 campaigns over 8 seeds): RF 0.855, XGBoost 0.847, average 0.855, weighted 0.847; true-High campaigns detected: 1.000 for all.

## Paired differences (mean [95% t-CI over seeds] (seeds better/worse))

| Metric | Average - RF | Average - XGB | Weighted - RF | Val pick - RF |
|---|---|---|---|---|
| Macro-F1 | -0.016 [-0.044, +0.011] (2/6) | -0.000 [-0.003, +0.003] (4/4) | +0.001 [-0.005, +0.008] (2/5) | -0.002 [-0.005, +0.001] (0/2) |
| High precision | -0.070 [-0.162, +0.021] (2/5) | -0.010 [-0.032, +0.011] (2/2) | +0.003 [-0.028, +0.034] (3/3) | -0.003 [-0.009, +0.004] (0/1) |
| High recall | +0.005 [-0.005, +0.015] (3/1) | +0.004 [-0.004, +0.012] (2/0) | +0.004 [-0.006, +0.015] (3/2) | -0.001 [-0.005, +0.002] (0/1) |
| Medium precision | -0.005 [-0.017, +0.008] (2/5) | +0.004 [-0.002, +0.010] (5/2) | -0.003 [-0.018, +0.012] (1/4) | -0.007 [-0.023, +0.009] (0/2) |
| Medium recall | -0.015 [-0.068, +0.039] (4/3) | +0.001 [-0.009, +0.011] (3/3) | +0.002 [-0.011, +0.015] (3/2) | +0.000 [-0.000, +0.001] (1/0) |
| Campaign detection | +0.000 [+0.000, +0.000] (0/0) | +0.006 [-0.009, +0.021] (1/0) | -0.006 [-0.021, +0.009] (0/1) | +0.000 [+0.000, +0.000] (0/0) |
| Log-loss | -0.0002 [-0.0009, +0.0005] (2/6) | -0.0039 [-0.0119, +0.0041] (1/7) | -0.0003 [-0.0008, +0.0002] (2/6) | -0.0000 [-0.0001, +0.0000] (1/1) |

## Per seed

| Seed | Weighted: RF weight | Val picks | Better on test | Test macro-F1 RF | XGB | Average | Weighted |
|---|---|---|---|---|---|---|---|
| 0 | 0.7 | rf | rf | 0.977 | 0.882 | 0.884 | 0.975 |
| 1 | 0.1 | rf | xgb | 0.922 | 0.933 | 0.925 | 0.939 |
| 2 | 0.5 | rf | xgb | 0.974 | 0.987 | 0.985 | 0.985 |
| 3 | 0.8 | rf | rf | 0.991 | 0.977 | 0.977 | 0.989 |
| 4 | 0.5 | xgb | rf | 0.979 | 0.969 | 0.974 | 0.974 |
| 5 | 0.5 | xgb | rf | 0.994 | 0.988 | 0.988 | 0.988 |
| 6 | 0.7 | rf | rf | 0.973 | 0.966 | 0.969 | 0.972 |
| 7 | 0.9 | rf | rf | 0.983 | 0.962 | 0.960 | 0.983 |

## Caveats

- 8 seeds, 12-20 test campaigns each; all CIs are wide and t-based. Simulator data only; the same author wrote the normal behaviour and the attacks.
- The weight and the validation pick are chosen on validation probabilities that the isotonic calibration was already fitted on, which flatters validation scores for both; this is the same protocol train.py uses.
- Not run: retraining, the OpenEMR re-score and the ensemble loading code, because the condition for deploying the average was not met. Numbers: `evaluation/MODEL_CHOICE.json`.
