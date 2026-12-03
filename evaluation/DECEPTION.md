# Deception with a safety guarantee: measured results

Generated 2026-12-02T17:35:31+00:00. **Synthetic data** (ml/simulate_events.py), 5 seeds, 28 days, 300 users per seed. A session is ever deceived if the gate put it on noise or decoys at any event. Rates are pooled over seeds with a 95 % Clopper-Pearson interval; 'worst role' averages each role's rate over seeds, then takes the maximum; 'roles above alpha' counts roles whose rate is significantly above alpha (one-sided binomial test, Holm-corrected over roles, 5 %), summed over seeds.

## Main result: time-ordered calibration

Detectors are trained on the first half of the period. Within the rest, earlier sessions calibrate the gate and later sessions evaluate it, as a deployment would.

**Detector: xgb**

| alpha | per-role gate: legit deceived [95 % CI] | worst role | roles above alpha | shared threshold: worst role | roles above alpha | attack sessions deceived | attacker reads on decoys |
|---|---|---|---|---|---|---|---|
| 0.1 | 9.83 % [9.17 %, 10.53 %] | 11.05 % | 0 / 25 | 14.10 % | 4 / 25 | 97.42 % | 96.89 % |
| 0.05 | 5.02 % [4.54 %, 5.54 %] | 5.94 % | 1 / 25 | 8.08 % | 2 / 25 | 95.80 % | 95.55 % |
| 0.02 | 2.23 % [1.91 %, 2.59 %] | 2.89 % | 3 / 25 | 4.06 % | 3 / 25 | 93.71 % | 56.36 % |
| 0.01 | 1.10 % [0.88 %, 1.36 %] | 1.40 % | 2 / 25 | 2.38 % | 1 / 25 | 92.07 % | 34.72 % |
| 0.005 | 0.27 % [0.16 %, 0.41 %] | 0.37 % | 0 / 25 | 1.32 % | 2 / 25 | 75.31 % | 0.00 % |

**Detector: iforest**

| alpha | per-role gate: legit deceived [95 % CI] | worst role | roles above alpha | shared threshold: worst role | roles above alpha | attack sessions deceived | attacker reads on decoys |
|---|---|---|---|---|---|---|---|
| 0.1 | 9.72 % [9.06 %, 10.41 %] | 11.88 % | 1 / 25 | 13.87 % | 2 / 25 | 78.50 % | 71.56 % |
| 0.05 | 4.96 % [4.48 %, 5.47 %] | 6.12 % | 1 / 25 | 7.06 % | 1 / 25 | 70.42 % | 65.23 % |
| 0.02 | 1.84 % [1.55 %, 2.17 %] | 2.50 % | 0 / 25 | 3.63 % | 1 / 25 | 56.10 % | 31.31 % |
| 0.01 | 0.85 % [0.65 %, 1.08 %] | 1.39 % | 0 / 25 | 1.64 % | 1 / 25 | 51.85 % | 21.40 % |
| 0.005 | 0.42 % [0.29 %, 0.60 %] | 0.68 % | 1 / 25 | 0.62 % | 1 / 25 | 39.76 % | 0.00 % |

## Random split (exchangeable setting assumed by the theory)

**Detector: xgb**

| alpha | per-role gate: legit deceived [95 % CI] | worst role | roles above alpha | shared threshold: worst role | roles above alpha | attack sessions deceived | attacker reads on decoys |
|---|---|---|---|---|---|---|---|
| 0.1 | 9.88 % [9.21 %, 10.58 %] | 10.93 % | 1 / 25 | 13.11 % | 5 / 25 | 96.45 % | 97.55 % |
| 0.05 | 5.05 % [4.56 %, 5.57 %] | 6.04 % | 2 / 25 | 7.86 % | 4 / 25 | 94.24 % | 96.34 % |
| 0.02 | 2.15 % [1.83 %, 2.50 %] | 3.13 % | 4 / 25 | 3.82 % | 3 / 25 | 91.86 % | 69.79 % |
| 0.01 | 1.03 % [0.81 %, 1.28 %] | 1.81 % | 3 / 25 | 2.04 % | 3 / 25 | 88.82 % | 37.31 % |
| 0.005 | 0.55 % [0.39 %, 0.74 %] | 0.92 % | 1 / 25 | 0.77 % | 1 / 25 | 71.50 % | 0.00 % |

**Detector: iforest**

| alpha | per-role gate: legit deceived [95 % CI] | worst role | roles above alpha | shared threshold: worst role | roles above alpha | attack sessions deceived | attacker reads on decoys |
|---|---|---|---|---|---|---|---|
| 0.1 | 10.80 % [10.11 %, 11.53 %] | 11.97 % | 3 / 25 | 16.25 % | 7 / 25 | 80.13 % | 77.38 % |
| 0.05 | 5.37 % [4.87 %, 5.90 %] | 5.79 % | 2 / 25 | 8.68 % | 3 / 25 | 72.82 % | 69.39 % |
| 0.02 | 1.83 % [1.54 %, 2.16 %] | 2.09 % | 0 / 25 | 4.17 % | 2 / 25 | 59.51 % | 47.61 % |
| 0.01 | 0.83 % [0.64 %, 1.06 %] | 1.05 % | 0 / 25 | 2.51 % | 2 / 25 | 54.98 % | 26.81 % |
| 0.005 | 0.27 % [0.16 %, 0.41 %] | 0.47 % | 0 / 25 | 1.00 % | 1 / 25 | 38.87 % | 0.00 % |

## Baselines (time-ordered calibration)

All rules use the same running-maximum decision; only the threshold differs. *Per-event conformal* calibrates on individual event scores (as conformal false-positive control for alert gating does) instead of whole-session maxima. *Per-role quantile* uses each role's empirical (1 - alpha) quantile without the finite-sample correction. *Per-role Neyman-Pearson* (umbrella algorithm, delta = 0.05) bounds the rate with probability 0.95 over the calibration draw.

| detector | alpha | rule | legit deceived | worst role | roles above alpha | attack sessions deceived |
|---|---|---|---|---|---|---|
| xgb | 0.1 | shared conformal | 9.65 % | 14.10 % | 4 / 25 | 97.34 % |
| xgb | 0.1 | **per-role conformal (ours)** | 9.83 % | 11.05 % | 0 / 25 | 97.42 % |
| xgb | 0.1 | per event conformal | 98.62 % | 99.60 % | 25 / 25 | 100.00 % |
| xgb | 0.1 | per role quantile | 10.28 % | 11.59 % | 0 / 25 | 97.42 % |
| xgb | 0.1 | per role neyman pearson | 7.34 % | 8.39 % | 0 / 25 | 96.93 % |
| xgb | 0.05 | shared conformal | 5.21 % | 8.08 % | 2 / 25 | 95.99 % |
| xgb | 0.05 | **per-role conformal (ours)** | 5.02 % | 5.94 % | 1 / 25 | 95.80 % |
| xgb | 0.05 | per event conformal | 91.86 % | 95.72 % | 25 / 25 | 100.00 % |
| xgb | 0.05 | per role quantile | 5.43 % | 6.14 % | 1 / 25 | 96.02 % |
| xgb | 0.05 | per role neyman pearson | 3.10 % | 3.77 % | 0 / 25 | 94.72 % |
| xgb | 0.02 | shared conformal | 2.21 % | 4.06 % | 3 / 25 | 93.93 % |
| xgb | 0.02 | **per-role conformal (ours)** | 2.23 % | 2.89 % | 3 / 25 | 93.71 % |
| xgb | 0.02 | per event conformal | 71.03 % | 78.32 % | 25 / 25 | 99.79 % |
| xgb | 0.02 | per role quantile | 2.52 % | 2.92 % | 3 / 25 | 93.93 % |
| xgb | 0.02 | per role neyman pearson | 1.06 % | 1.56 % | 0 / 25 | 87.70 % |
| xgb | 0.01 | shared conformal | 1.14 % | 2.38 % | 1 / 25 | 92.27 % |
| xgb | 0.01 | **per-role conformal (ours)** | 1.10 % | 1.40 % | 2 / 25 | 92.07 % |
| xgb | 0.01 | per event conformal | 50.44 % | 57.84 % | 25 / 25 | 99.57 % |
| xgb | 0.01 | per role quantile | 1.50 % | 1.80 % | 3 / 25 | 93.32 % |
| xgb | 0.01 | per role neyman pearson | 0.16 % | 0.37 % | 0 / 25 | 55.74 % |
| xgb | 0.005 | shared conformal | 0.57 % | 1.32 % | 2 / 25 | 89.59 % |
| xgb | 0.005 | **per-role conformal (ours)** | 0.27 % | 0.37 % | 0 / 25 | 75.31 % |
| xgb | 0.005 | per event conformal | 33.84 % | 40.61 % | 25 / 25 | 99.45 % |
| xgb | 0.005 | per role quantile | 0.87 % | 1.39 % | 3 / 25 | 92.33 % |
| xgb | 0.005 | per role neyman pearson | 0.04 % | 0.08 % | 0 / 25 | 37.68 % |
| iforest | 0.1 | shared conformal | 9.60 % | 13.87 % | 2 / 25 | 77.02 % |
| iforest | 0.1 | **per-role conformal (ours)** | 9.72 % | 11.88 % | 1 / 25 | 78.50 % |
| iforest | 0.1 | per event conformal | 86.69 % | 94.92 % | 25 / 25 | 97.30 % |
| iforest | 0.1 | per role quantile | 10.02 % | 11.88 % | 1 / 25 | 78.59 % |
| iforest | 0.1 | per role neyman pearson | 7.65 % | 8.48 % | 0 / 25 | 76.68 % |
| iforest | 0.05 | shared conformal | 4.67 % | 7.06 % | 1 / 25 | 70.30 % |
| iforest | 0.05 | **per-role conformal (ours)** | 4.96 % | 6.12 % | 1 / 25 | 70.42 % |
| iforest | 0.05 | per event conformal | 67.51 % | 82.68 % | 25 / 25 | 95.57 % |
| iforest | 0.05 | per role quantile | 5.69 % | 7.85 % | 3 / 25 | 70.51 % |
| iforest | 0.05 | per role neyman pearson | 3.23 % | 3.87 % | 0 / 25 | 69.01 % |
| iforest | 0.02 | shared conformal | 2.01 % | 3.63 % | 1 / 25 | 56.32 % |
| iforest | 0.02 | **per-role conformal (ours)** | 1.84 % | 2.50 % | 0 / 25 | 56.10 % |
| iforest | 0.02 | per event conformal | 45.41 % | 63.53 % | 25 / 25 | 92.67 % |
| iforest | 0.02 | per role quantile | 2.39 % | 3.83 % | 2 / 25 | 56.53 % |
| iforest | 0.02 | per role neyman pearson | 0.90 % | 1.52 % | 0 / 25 | 50.91 % |
| iforest | 0.01 | shared conformal | 0.97 % | 1.64 % | 1 / 25 | 52.64 % |
| iforest | 0.01 | **per-role conformal (ours)** | 0.85 % | 1.39 % | 0 / 25 | 51.85 % |
| iforest | 0.01 | per event conformal | 33.98 % | 49.27 % | 25 / 25 | 88.96 % |
| iforest | 0.01 | per role quantile | 1.33 % | 2.11 % | 1 / 25 | 53.13 % |
| iforest | 0.01 | per role neyman pearson | 0.29 % | 0.68 % | 0 / 25 | 25.30 % |
| iforest | 0.005 | shared conformal | 0.40 % | 0.62 % | 1 / 25 | 50.37 % |
| iforest | 0.005 | **per-role conformal (ours)** | 0.42 % | 0.68 % | 1 / 25 | 39.76 % |
| iforest | 0.005 | per event conformal | 25.98 % | 37.65 % | 25 / 25 | 82.99 % |
| iforest | 0.005 | per role quantile | 0.87 % | 1.19 % | 4 / 25 | 51.25 % |
| iforest | 0.005 | per role neyman pearson | 0.04 % | 0.09 % | 0 / 25 | 12.96 % |

## Fixed threshold on the detector's probability (no guarantee)

| threshold | legit deceived | worst role | attack sessions deceived |
|---|---|---|---|
| 0.5 | 0.88 % | 2.75 % | 91.29 % |
| 0.75 | 0.62 % | 1.88 % | 89.18 % |
| 0.9 | 0.44 % | 1.48 % | 87.10 % |

## Contaminated calibration (alpha = 0.01, shared threshold, time-ordered)

Attack sessions mislabelled as legitimate, as a share of the legitimate calibration sessions. *Random*: any attack session (mostly detected, high-scoring ones). *Stealthiest*: the lowest-scoring attack sessions, the ones most likely to go unnoticed and be mislabelled in practice.

| detector | contamination | share added | legit deceived [95 % CI] | attack sessions deceived |
|---|---|---|---|---|
| xgb | random | 0.0 | 1.14 % [0.91 %, 1.41 %] | 92.27 % |
| xgb | random | 0.01 | 0.16 % [0.08 %, 0.28 %] | 83.75 % |
| xgb | random | 0.05 | 0.00 % [0.00 %, 0.05 %] | 19.45 % |
| xgb | stealthiest | 0.0 | 1.14 % [0.91 %, 1.41 %] | 92.27 % |
| xgb | stealthiest | 0.01 | 1.09 % [0.87 %, 1.35 %] | 91.89 % |
| xgb | stealthiest | 0.05 | 0.12 % [0.05 %, 0.23 %] | 76.24 % |
| iforest | random | 0.0 | 0.97 % [0.76 %, 1.22 %] | 52.64 % |
| iforest | random | 0.01 | 0.41 % [0.28 %, 0.58 %] | 50.27 % |
| iforest | random | 0.05 | 0.08 % [0.03 %, 0.17 %] | 27.85 % |
| iforest | stealthiest | 0.0 | 0.97 % [0.76 %, 1.22 %] | 52.64 % |
| iforest | stealthiest | 0.01 | 1.02 % [0.81 %, 1.27 %] | 52.77 % |
| iforest | stealthiest | 0.05 | 0.82 % [0.63 %, 1.05 %] | 51.76 % |

## Drift: legitimate read rates x1.8 after deployment (alpha = 0.01)

| detector | stale calibration: legit deceived | recalibrated on 7 recent days | attack deceived (stale / recalibrated) |
|---|---|---|---|
| xgb | 2.12 % | 0.87 % | 89.92 % / 84.14 % |
| iforest | 6.92 % | 0.88 % | 58.67 % / 41.68 % |

## Reading the tables

- The guarantee is P(legitimate session ever deceived) <= alpha under exchangeability; the per-role gate makes it hold inside each role.
- The worst role is the maximum over several noisy estimates, so it can sit above alpha by chance; 'roles above alpha' tests whether any role is significantly above it.
- Contamination is conservative only when the mislabelled sessions score above the clean threshold; low-scoring (stealthy) attacks can lower it.
- All numbers are on simulated data written by the same author as the detector; they test the method's mechanics, not real-world performance.
