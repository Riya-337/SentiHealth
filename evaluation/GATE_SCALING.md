# Gate scaling: does the per-role deception guarantee hold as the population grows?

Generated 2026-12-02T15:32:30+00:00 by `ml/experiments/gate_scaling.py`. **Synthetic data** (ml/simulate_events.py). Populations 120, 300, 600, 1200 users, 14 days each (so the post-training period, and the calibration share of it, is the same number of days at every size), seeds per size: 120: 8, 300: 8, 600: 8, 1200: 8. Detectors (XGBoost, Isolation Forest) train on sessions starting in the first half; the rest is split 50/50 into calibration and evaluation sessions. A session is *ever deceived* if its running-maximum score exceeded its threshold at some event. Gate: `DeceptionGate`, noise level alpha, full-decoy level alpha/5; roles = nurse, doctor, admin, billing, it_staff (attack sessions without a staff role fall in the group *unauthenticated*, which uses the pooled threshold).

Intervals: the bracketed 95 % interval is a **user-cluster bootstrap** (users resampled, because sessions of one user are dependent; for a rate pooled over seeds the cluster is a user within a seed). It is the one to rely on. 'Roles above alpha' means a role whose bootstrap interval lies entirely above alpha (no multiplicity correction; with 5 roles x several seeds a few chance exceedances are expected at 95 %).

## What the per-role gate does when a role is too small

Read from `ml/safe_deception.py`, not assumed. `DeceptionGate.fit` computes one threshold per role with `conformal_threshold`, which returns **+infinity when ceil((n+1)(1-alpha)) > n**, i.e. when n < ceil(1/alpha) - 1 (n < 99 at alpha = 1 %, n < 19 at alpha = 5 %). `thresholds()` then returns that infinity for the role. There is **no fallback to the pooled gate** for a small staff role: the role is simply never deceived (neither legitimate users nor attackers using that role), and a staff role absent from calibration is likewise never deceived. Only the non-clinical group `unauthenticated` uses the pooled threshold. So at small sizes the per-role guarantee holds *vacuously* (0 % deception) and the cost shows up as lost attack detection, not as violations. The tables below separate the two.

## Per-role calibration set sizes (legitimate sessions, random split)

Mean over seeds (min-max). Staff users per role are the mean number of legitimate users with at least one session.

| users | nurse | doctor | admin | billing | it_staff |
|---|---|---|---|---|---|
| 120 | 122 (109-146); 45 users | 67 (53-88); 24 users | 29 (22-33); 13 users | 39 (30-48); 17 users | 44 (32-58); 20 users |
| 300 | 314 (279-341); 117 users | 155 (133-188); 57 users | 70 (45-96); 32 users | 97 (76-109); 47 users | 109 (84-140); 48 users |
| 600 | 634 (602-676); 236 users | 320 (278-358); 118 users | 134 (109-154); 61 users | 208 (188-232); 94 users | 206 (162-243); 90 users |
| 1200 | 1272 (1229-1334); 475 users | 657 (613-722); 241 users | 258 (195-292); 117 users | 406 (371-456); 183 users | 422 (386-453); 184 users |

Temporal split (earlier half of the post-training sessions calibrates):

| users | nurse | doctor | admin | billing | it_staff |
|---|---|---|---|---|---|
| 120 | 116 (93-136) | 67 (54-80) | 32 (18-41) | 42 (27-56) | 51 (33-69) |
| 300 | 282 (241-335) | 153 (133-179) | 76 (55-90) | 118 (98-142) | 123 (92-160) |
| 600 | 559 (523-608) | 313 (267-358) | 160 (128-192) | 240 (202-263) | 234 (200-283) |
| 1200 | 1113 (1053-1187) | 642 (600-692) | 306 (261-330) | 465 (442-518) | 489 (470-512) |

## Legitimate sessions deceived vs alpha: Random split (exchangeable setting assumed by the theory)

**Detector: xgb**

| alpha | users | legit sessions evaluated | overall rate [95 % user-cluster CI] | pooled Clopper-Pearson (sessions as independent) | seed-mean rate [t CI over seeds] | worst role (rate) | roles above alpha | roles disabled (role-seeds) |
|---|---|---|---|---|---|---|---|---|
| 1% | 120 | 2403 | 0.33 % [0.12 %, 0.58 %] | [0.14 %, 0.65 %] | 0.33 % [-0.00 %, 0.67 %] | nurse (0.82 %) | none | 32 / 40 |
| 1% | 300 | 5973 | 0.82 % [0.59 %, 1.05 %] | [0.61 %, 1.08 %] | 0.82 % [0.45 %, 1.19 %] | it_staff (1.26 %) | none | 13 / 40 |
| 1% | 600 | 12067 | 0.82 % [0.66 %, 0.97 %] | [0.67 %, 1.00 %] | 0.82 % [0.69 %, 0.95 %] | doctor (1.40 %) | none | 0 / 40 |
| 1% | 1200 | 24120 | 0.82 % [0.71 %, 0.94 %] | [0.71 %, 0.94 %] | 0.82 % [0.68 %, 0.97 %] | doctor (0.97 %) | none | 0 / 40 |
| 5% | 120 | 2403 | 4.45 % [3.71 %, 5.37 %] | [3.66 %, 5.36 %] | 4.49 % [2.52 %, 6.46 %] | admin (6.49 %) | none | 0 / 40 |
| 5% | 300 | 5973 | 4.82 % [4.28 %, 5.38 %] | [4.29 %, 5.40 %] | 4.81 % [3.56 %, 6.06 %] | nurse (5.33 %) | none | 0 / 40 |
| 5% | 600 | 12067 | 4.43 % [4.10 %, 4.80 %] | [4.07 %, 4.81 %] | 4.43 % [4.00 %, 4.86 %] | it_staff (4.81 %) | none | 0 / 40 |
| 5% | 1200 | 24120 | 4.94 % [4.69 %, 5.21 %] | [4.67 %, 5.22 %] | 4.94 % [4.53 %, 5.34 %] | nurse (5.36 %) | none | 0 / 40 |

**Detector: iforest**

| alpha | users | legit sessions evaluated | overall rate [95 % user-cluster CI] | pooled Clopper-Pearson (sessions as independent) | seed-mean rate [t CI over seeds] | worst role (rate) | roles above alpha | roles disabled (role-seeds) |
|---|---|---|---|---|---|---|---|---|
| 1% | 120 | 2403 | 0.33 % [0.13 %, 0.58 %] | [0.14 %, 0.65 %] | 0.33 % [0.04 %, 0.63 %] | nurse (0.82 %) | none | 32 / 40 |
| 1% | 300 | 5973 | 0.80 % [0.60 %, 1.04 %] | [0.59 %, 1.06 %] | 0.80 % [0.60 %, 1.01 %] | billing (1.65 %) | none | 13 / 40 |
| 1% | 600 | 12067 | 0.88 % [0.71 %, 1.05 %] | [0.72 %, 1.06 %] | 0.88 % [0.63 %, 1.13 %] | nurse (1.15 %) | none | 0 / 40 |
| 1% | 1200 | 24120 | 0.83 % [0.72 %, 0.94 %] | [0.72 %, 0.95 %] | 0.83 % [0.68 %, 0.98 %] | it_staff (1.09 %) | none | 0 / 40 |
| 5% | 120 | 2403 | 4.33 % [3.50 %, 5.24 %] | [3.55 %, 5.22 %] | 4.32 % [3.16 %, 5.48 %] | doctor (5.50 %) | none | 0 / 40 |
| 5% | 300 | 5973 | 4.99 % [4.44 %, 5.58 %] | [4.45 %, 5.57 %] | 4.99 % [4.11 %, 5.86 %] | billing (5.76 %) | none | 0 / 40 |
| 5% | 600 | 12067 | 5.21 % [4.82 %, 5.61 %] | [4.82 %, 5.62 %] | 5.21 % [4.45 %, 5.97 %] | admin (5.82 %) | none | 0 / 40 |
| 5% | 1200 | 24120 | 5.07 % [4.79 %, 5.35 %] | [4.79 %, 5.35 %] | 5.07 % [4.61 %, 5.52 %] | nurse (5.36 %) | none | 0 / 40 |

**Per role, detector xgb** (rate [95 % user-cluster CI]; calibration sessions mean; role-seeds with the role disabled)

alpha = 1%

| users | nurse | doctor | admin | billing | it_staff |
|---|---|---|---|---|---|
| 120 | 0.82 % [0.32 %, 1.44 %]; n_cal 122; off 0/8 | 0.00 % [0.00 %, 0.00 %]; n_cal 67; off 8/8 | 0.00 % [0.00 %, 0.00 %]; n_cal 29; off 8/8 | 0.00 % [0.00 %, 0.00 %]; n_cal 39; off 8/8 | 0.00 % [0.00 %, 0.00 %]; n_cal 44; off 8/8 |
| 300 | 1.02 % [0.62 %, 1.45 %]; n_cal 314; off 0/8 | 0.88 % [0.41 %, 1.41 %]; n_cal 155; off 0/8 | 0.00 % [0.00 %, 0.00 %]; n_cal 70; off 8/8 | 0.24 % [0.00 %, 0.60 %]; n_cal 97; off 3/8 | 1.26 % [0.56 %, 2.00 %]; n_cal 109; off 2/8 |
| 600 | 0.73 % [0.50 %, 0.99 %]; n_cal 634; off 0/8 | 1.40 % [0.95 %, 1.87 %]; n_cal 320; off 0/8 | 1.07 % [0.46 %, 1.68 %]; n_cal 134; off 0/8 | 0.36 % [0.12 %, 0.69 %]; n_cal 208; off 0/8 | 0.49 % [0.18 %, 0.86 %]; n_cal 206; off 0/8 |
| 1200 | 0.96 % [0.78 %, 1.16 %]; n_cal 1272; off 0/8 | 0.97 % [0.72 %, 1.26 %]; n_cal 657; off 0/8 | 0.32 % [0.09 %, 0.60 %]; n_cal 258; off 0/8 | 0.60 % [0.35 %, 0.88 %]; n_cal 406; off 0/8 | 0.68 % [0.42 %, 0.97 %]; n_cal 422; off 0/8 |

alpha = 5%

| users | nurse | doctor | admin | billing | it_staff |
|---|---|---|---|---|---|
| 120 | 5.25 % [3.83 %, 6.68 %]; n_cal 122; off 0/8 | 3.23 % [1.85 %, 4.70 %]; n_cal 67; off 0/8 | 6.49 % [3.18 %, 9.76 %]; n_cal 29; off 0/8 | 4.83 % [2.75 %, 7.39 %]; n_cal 39; off 0/8 | 2.61 % [1.26 %, 4.37 %]; n_cal 44; off 0/8 |
| 300 | 5.33 % [4.46 %, 6.23 %]; n_cal 314; off 0/8 | 5.27 % [3.99 %, 6.66 %]; n_cal 155; off 0/8 | 4.11 % [2.39 %, 5.88 %]; n_cal 70; off 0/8 | 3.53 % [2.42 %, 4.77 %]; n_cal 97; off 0/8 | 4.46 % [3.17 %, 5.86 %]; n_cal 109; off 0/8 |
| 600 | 4.78 % [4.17 %, 5.36 %]; n_cal 634; off 0/8 | 4.05 % [3.25 %, 4.83 %]; n_cal 320; off 0/8 | 4.57 % [3.38 %, 5.82 %]; n_cal 134; off 0/8 | 3.45 % [2.56 %, 4.38 %]; n_cal 208; off 0/8 | 4.81 % [3.80 %, 5.77 %]; n_cal 206; off 0/8 |
| 1200 | 5.36 % [4.92 %, 5.80 %]; n_cal 1272; off 0/8 | 4.22 % [3.68 %, 4.79 %]; n_cal 657; off 0/8 | 4.78 % [3.90 %, 5.65 %]; n_cal 258; off 0/8 | 4.53 % [3.70 %, 5.33 %]; n_cal 406; off 0/8 | 5.26 % [4.47 %, 5.99 %]; n_cal 422; off 0/8 |

## Legitimate sessions deceived vs alpha: Time-ordered calibration (deployment-like; not exchangeable)

**Detector: xgb**

| alpha | users | legit sessions evaluated | overall rate [95 % user-cluster CI] | pooled Clopper-Pearson (sessions as independent) | seed-mean rate [t CI over seeds] | worst role (rate) | roles above alpha | roles disabled (role-seeds) |
|---|---|---|---|---|---|---|---|---|
| 1% | 120 | 2364 | 0.25 % [0.08 %, 0.47 %] | [0.09 %, 0.55 %] | 0.26 % [-0.08 %, 0.59 %] | nurse (0.58 %) | none | 33 / 40 |
| 1% | 300 | 5917 | 1.06 % [0.80 %, 1.33 %] | [0.82 %, 1.36 %] | 1.06 % [0.63 %, 1.48 %] | nurse (1.62 %) | nurse | 10 / 40 |
| 1% | 600 | 12038 | 1.20 % [1.00 %, 1.40 %] | [1.01 %, 1.41 %] | 1.20 % [0.83 %, 1.57 %] | billing (1.47 %) | doctor | 0 / 40 |
| 1% | 1200 | 24130 | 1.24 % [1.11 %, 1.37 %] | [1.10 %, 1.39 %] | 1.24 % [0.80 %, 1.68 %] | billing (1.52 %) | nurse, billing | 0 / 40 |
| 5% | 120 | 2364 | 4.74 % [3.85 %, 5.62 %] | [3.92 %, 5.67 %] | 4.80 % [3.41 %, 6.20 %] | doctor (6.82 %) | none | 1 / 40 |
| 5% | 300 | 5917 | 6.03 % [5.33 %, 6.64 %] | [5.44 %, 6.67 %] | 6.01 % [4.72 %, 7.31 %] | it_staff (8.02 %) | doctor, admin, it_staff | 0 / 40 |
| 5% | 600 | 12038 | 6.45 % [6.01 %, 6.88 %] | [6.01 %, 6.90 %] | 6.45 % [5.25 %, 7.65 %] | it_staff (7.66 %) | nurse, doctor, it_staff | 0 / 40 |
| 5% | 1200 | 24130 | 5.88 % [5.60 %, 6.19 %] | [5.59 %, 6.19 %] | 5.90 % [4.48 %, 7.31 %] | doctor (7.27 %) | nurse, doctor | 0 / 40 |

**Detector: iforest**

| alpha | users | legit sessions evaluated | overall rate [95 % user-cluster CI] | pooled Clopper-Pearson (sessions as independent) | seed-mean rate [t CI over seeds] | worst role (rate) | roles above alpha | roles disabled (role-seeds) |
|---|---|---|---|---|---|---|---|---|
| 1% | 120 | 2364 | 0.72 % [0.38 %, 1.10 %] | [0.42 %, 1.15 %] | 0.74 % [0.21 %, 1.27 %] | nurse (1.66 %) | none | 33 / 40 |
| 1% | 300 | 5917 | 1.01 % [0.77 %, 1.29 %] | [0.77 %, 1.30 %] | 1.02 % [0.64 %, 1.40 %] | nurse (1.51 %) | nurse | 10 / 40 |
| 1% | 600 | 12038 | 1.38 % [1.18 %, 1.58 %] | [1.18 %, 1.60 %] | 1.38 % [0.97 %, 1.79 %] | doctor (2.25 %) | doctor | 0 / 40 |
| 1% | 1200 | 24130 | 1.38 % [1.25 %, 1.53 %] | [1.24 %, 1.54 %] | 1.38 % [1.18 %, 1.59 %] | nurse (1.68 %) | nurse, doctor | 0 / 40 |
| 5% | 120 | 2364 | 4.74 % [3.91 %, 5.63 %] | [3.92 %, 5.67 %] | 4.78 % [3.17 %, 6.38 %] | nurse (5.26 %) | none | 1 / 40 |
| 5% | 300 | 5917 | 5.19 % [4.61 %, 5.79 %] | [4.64 %, 5.78 %] | 5.19 % [4.36 %, 6.02 %] | nurse (6.29 %) | nurse | 0 / 40 |
| 5% | 600 | 12038 | 5.67 % [5.25 %, 6.11 %] | [5.27 %, 6.10 %] | 5.68 % [5.02 %, 6.33 %] | doctor (7.07 %) | doctor | 0 / 40 |
| 5% | 1200 | 24130 | 5.84 % [5.55 %, 6.14 %] | [5.54 %, 6.14 %] | 5.84 % [5.44 %, 6.23 %] | doctor (6.62 %) | nurse, doctor | 0 / 40 |

**Per role, detector xgb** (rate [95 % user-cluster CI]; calibration sessions mean; role-seeds with the role disabled)

alpha = 1%

| users | nurse | doctor | admin | billing | it_staff |
|---|---|---|---|---|---|
| 120 | 0.58 % [0.19 %, 1.07 %]; n_cal 116; off 1/8 | 0.00 % [0.00 %, 0.00 %]; n_cal 67; off 8/8 | 0.00 % [0.00 %, 0.00 %]; n_cal 32; off 8/8 | 0.00 % [0.00 %, 0.00 %]; n_cal 42; off 8/8 | 0.00 % [0.00 %, 0.00 %]; n_cal 51; off 8/8 |
| 300 | 1.62 % [1.14 %, 2.08 %] **ABOVE**; n_cal 282; off 0/8 | 0.87 % [0.39 %, 1.39 %]; n_cal 153; off 0/8 | 0.00 % [0.00 %, 0.00 %]; n_cal 76; off 8/8 | 0.29 % [0.00 %, 0.75 %]; n_cal 118; off 1/8 | 0.79 % [0.26 %, 1.46 %]; n_cal 123; off 1/8 |
| 600 | 0.99 % [0.75 %, 1.27 %]; n_cal 559; off 0/8 | 1.41 % [1.00 %, 1.88 %] **ABOVE**; n_cal 313; off 0/8 | 1.09 % [0.44 %, 1.87 %]; n_cal 160; off 0/8 | 1.47 % [0.85 %, 2.22 %]; n_cal 240; off 0/8 | 1.41 % [0.84 %, 2.04 %]; n_cal 234; off 0/8 |
| 1200 | 1.31 % [1.09 %, 1.51 %] **ABOVE**; n_cal 1113; off 0/8 | 1.19 % [0.89 %, 1.47 %]; n_cal 642; off 0/8 | 0.90 % [0.52 %, 1.38 %]; n_cal 306; off 0/8 | 1.52 % [1.06 %, 2.02 %] **ABOVE**; n_cal 465; off 0/8 | 0.98 % [0.63 %, 1.36 %]; n_cal 489; off 0/8 |

alpha = 5%

| users | nurse | doctor | admin | billing | it_staff |
|---|---|---|---|---|---|
| 120 | 4.97 % [3.61 %, 6.39 %]; n_cal 116; off 0/8 | 6.82 % [4.61 %, 9.19 %]; n_cal 67; off 0/8 | 2.88 % [0.95 %, 5.09 %]; n_cal 32; off 1/8 | 2.56 % [0.74 %, 4.69 %]; n_cal 42; off 0/8 | 3.65 % [1.83 %, 5.76 %]; n_cal 51; off 0/8 |
| 300 | 5.34 % [4.51 %, 6.20 %]; n_cal 282; off 0/8 | 6.62 % [5.19 %, 8.11 %] **ABOVE**; n_cal 153; off 0/8 | 7.39 % [5.10 %, 9.75 %] **ABOVE**; n_cal 76; off 0/8 | 4.53 % [2.92 %, 6.35 %]; n_cal 118; off 0/8 | 8.02 % [6.09 %, 9.88 %] **ABOVE**; n_cal 123; off 0/8 |
| 600 | 6.20 % [5.58 %, 6.90 %] **ABOVE**; n_cal 559; off 0/8 | 7.14 % [6.17 %, 8.16 %] **ABOVE**; n_cal 313; off 0/8 | 5.25 % [3.91 %, 6.66 %]; n_cal 160; off 0/8 | 5.69 % [4.44 %, 7.01 %]; n_cal 240; off 0/8 | 7.66 % [6.24 %, 9.14 %] **ABOVE**; n_cal 234; off 0/8 |
| 1200 | 5.74 % [5.31 %, 6.22 %] **ABOVE**; n_cal 1113; off 0/8 | 7.27 % [6.52 %, 8.02 %] **ABOVE**; n_cal 642; off 0/8 | 4.91 % [3.94 %, 5.95 %]; n_cal 306; off 0/8 | 4.46 % [3.72 %, 5.24 %]; n_cal 465; off 0/8 | 5.83 % [4.93 %, 6.81 %]; n_cal 489; off 0/8 |

## Where the guarantee starts to hold: realised rate by the role's calibration set size

Every (size, seed, role) cell is binned by its number of legitimate calibration sessions. The rate is legitimate evaluation sessions deceived over all cells in the bin (user-cluster bootstrap CI). *Cells disabled* = threshold +inf. *Share of cells above alpha / above 2 alpha* is over enabled cells with at least 20 evaluation sessions: it shows how often a single calibration draw of that size leaves a role over the limit, which is a stricter question than the in-expectation guarantee.

**random split, detector xgb, alpha = 1%**

| calibration sessions per role | role cells | disabled | evaluation sessions | deceived | rate [95 % CI] | cells above alpha | cells above 2 alpha | significantly above alpha |
|---|---|---|---|---|---|---|---|---|
| 20-49 | 22 | 22 | 794 | 0 | 0.00 % [0.00 %, 0.00 %] | n/a | n/a | no |
| 50-98 | 23 | 23 | 1652 | 0 | 0.00 % [0.00 %, 0.00 %] | n/a | n/a | no |
| 99-149 | 29 | 0 | 3647 | 39 | 1.07 % [0.74 %, 1.42 %] | 52 % | 14 % | no |
| 150-249 | 24 | 0 | 4772 | 20 | 0.42 % [0.23 %, 0.63 %] | 17 % | 0 % | no |
| 250-499 | 38 | 0 | 13214 | 109 | 0.82 % [0.68 %, 0.98 %] | 34 % | 3 % | no |
| 500+ | 24 | 0 | 20484 | 186 | 0.91 % [0.78 %, 1.04 %] | 33 % | 0 % | no |

**random split, detector xgb, alpha = 5%**

| calibration sessions per role | role cells | disabled | evaluation sessions | deceived | rate [95 % CI] | cells above alpha | cells above 2 alpha | significantly above alpha |
|---|---|---|---|---|---|---|---|---|
| 20-49 | 22 | 0 | 794 | 34 | 4.28 % [3.01 %, 5.65 %] | 33 % | 10 % | no |
| 50-98 | 23 | 0 | 1652 | 67 | 4.06 % [3.12 %, 5.08 %] | 35 % | 0 % | no |
| 99-149 | 29 | 0 | 3647 | 162 | 4.44 % [3.76 %, 5.12 %] | 34 % | 3 % | no |
| 150-249 | 24 | 0 | 4772 | 210 | 4.40 % [3.83 %, 5.05 %] | 25 % | 4 % | no |
| 250-499 | 38 | 0 | 13214 | 638 | 4.83 % [4.45 %, 5.23 %] | 45 % | 3 % | no |
| 500+ | 24 | 0 | 20484 | 1009 | 4.93 % [4.63 %, 5.23 %] | 46 % | 0 % | no |

**temporal split, detector xgb, alpha = 1%**

| calibration sessions per role | role cells | disabled | evaluation sessions | deceived | rate [95 % CI] | cells above alpha | cells above 2 alpha | significantly above alpha |
|---|---|---|---|---|---|---|---|---|
| 0-19 | 1 | 1 | 32 | 0 | 0.00 % [0.00 %, 0.00 %] | n/a | n/a | no |
| 20-49 | 17 | 17 | 522 | 0 | 0.00 % [0.00 %, 0.00 %] | n/a | n/a | no |
| 50-98 | 25 | 25 | 1563 | 0 | 0.00 % [0.00 %, 0.00 %] | n/a | n/a | no |
| 99-149 | 27 | 0 | 2996 | 22 | 0.73 % [0.47 %, 1.03 %] | 30 % | 15 % | no |
| 150-249 | 25 | 0 | 4352 | 63 | 1.45 % [1.07 %, 1.83 %] | 56 % | 20 % | YES |
| 250-499 | 37 | 0 | 11023 | 139 | 1.26 % [1.05 %, 1.45 %] | 57 % | 19 % | YES |
| 500+ | 28 | 0 | 23961 | 288 | 1.20 % [1.07 %, 1.34 %] | 64 % | 4 % | YES |

**temporal split, detector xgb, alpha = 5%**

| calibration sessions per role | role cells | disabled | evaluation sessions | deceived | rate [95 % CI] | cells above alpha | cells above 2 alpha | significantly above alpha |
|---|---|---|---|---|---|---|---|---|
| 0-19 | 1 | 1 | 32 | 0 | 0.00 % [0.00 %, 0.00 %] | n/a | n/a | no |
| 20-49 | 17 | 0 | 522 | 14 | 2.68 % [1.34 %, 4.24 %] | 25 % | 0 % | no |
| 50-98 | 25 | 0 | 1563 | 93 | 5.95 % [4.75 %, 7.07 %] | 44 % | 16 % | no |
| 99-149 | 27 | 0 | 2996 | 176 | 5.87 % [5.02 %, 6.71 %] | 52 % | 11 % | YES |
| 150-249 | 25 | 0 | 4352 | 283 | 6.50 % [5.76 %, 7.27 %] | 76 % | 16 % | YES |
| 250-499 | 37 | 0 | 11023 | 623 | 5.65 % [5.22 %, 6.10 %] | 51 % | 3 % | YES |
| 500+ | 28 | 0 | 23961 | 1476 | 6.16 % [5.84 %, 6.47 %] | 71 % | 4 % | YES |

## Attack sessions: deception rate and time to deception

Per-role gate. Attack sessions in the evaluation period (the simulator's campaign count is fixed per period, **not** scaled with users, so there are the same ~80 attack campaigns at every size and the attack intervals do not tighten with population). *Gate state*: attack sessions whose staff role was enabled / disabled (+inf) in that seed's gate; unauthenticated attackers always use the pooled threshold. Time to deception = minutes from the session's first attack record to the first event over the threshold (negative or zero: deceived at or before the first attack record, because the session began earlier or the legitimate prelude already scored high).

**random split, detector xgb**

| alpha | users | attack sessions | deceived [95 % CI] | enabled-role attacks | disabled-role attacks | unauthenticated | full decoy (alpha/5) | median min to deception [95 % CI] | share deceived at/before first attack record |
|---|---|---|---|---|---|---|---|---|---|
| 1% | 120 | 683 | 49.05 % [45.39 %, 52.71 %] | 67.95 % (106/156) | 0.00 % (0/262) | 86.42 % (229/265) | 0.00 % | 0 [0, 0] (n=335) | 98 % |
| 1% | 300 | 826 | 73.00 % [69.85 %, 76.27 %] | 79.52 % (330/415) | 0.00 % (0/104) | 88.93 % (273/307) | 32.08 % | 0 [0, 0] (n=603) | 95 % |
| 1% | 600 | 714 | 86.97 % [84.45 %, 89.50 %] | 85.40 % (392/459) | n/a (0/0) | 89.80 % (229/255) | 48.60 % | 0 [0, 0] (n=621) | 96 % |
| 1% | 1200 | 688 | 89.68 % [87.21 %, 91.86 %] | 89.06 % (399/448) | n/a (0/0) | 90.83 % (218/240) | 57.85 % | 0 [0, 0] (n=617) | 94 % |
| 5% | 120 | 683 | 90.19 % [87.85 %, 92.39 %] | 91.87 % (384/418) | n/a (0/0) | 87.55 % (232/265) | 49.05 % | 0 [0, 0] (n=616) | 98 % |
| 5% | 300 | 826 | 94.31 % [92.74 %, 95.88 %] | 94.22 % (489/519) | n/a (0/0) | 94.46 % (290/307) | 73.00 % | 0 [0, 0] (n=779) | 97 % |
| 5% | 600 | 714 | 96.92 % [95.66 %, 98.04 %] | 96.51 % (443/459) | n/a (0/0) | 97.65 % (249/255) | 86.97 % | 0 [0, 0] (n=692) | 95 % |
| 5% | 1200 | 688 | 98.26 % [97.24 %, 99.13 %] | 97.54 % (437/448) | n/a (0/0) | 99.58 % (239/240) | 89.68 % | 0 [0, 0] (n=676) | 94 % |

**random split, detector iforest**

| alpha | users | attack sessions | deceived [95 % CI] | enabled-role attacks | disabled-role attacks | unauthenticated | full decoy (alpha/5) | median min to deception [95 % CI] | share deceived at/before first attack record |
|---|---|---|---|---|---|---|---|---|---|
| 1% | 120 | 683 | 27.38 % [24.15 %, 30.89 %] | 69.87 % (109/156) | 0.00 % (0/262) | 29.43 % (78/265) | 0.00 % | 0 [0, 0] (n=187) | 84 % |
| 1% | 300 | 826 | 47.22 % [43.83 %, 50.73 %] | 70.60 % (293/415) | 0.00 % (0/104) | 31.60 % (97/307) | 6.66 % | 0 [0, 0] (n=390) | 83 % |
| 1% | 600 | 714 | 48.32 % [44.96 %, 52.24 %] | 62.09 % (285/459) | n/a (0/0) | 23.53 % (60/255) | 20.17 % | 0 [0, 0] (n=345) | 88 % |
| 1% | 1200 | 688 | 51.16 % [47.38 %, 54.94 %] | 66.74 % (299/448) | n/a (0/0) | 22.08 % (53/240) | 23.26 % | 0 [0, 0] (n=352) | 89 % |
| 5% | 120 | 683 | 74.67 % [71.30 %, 77.89 %] | 76.79 % (321/418) | n/a (0/0) | 71.32 % (189/265) | 27.38 % | 0 [0, 0] (n=510) | 82 % |
| 5% | 300 | 826 | 76.39 % [73.60 %, 79.06 %] | 75.34 % (391/519) | n/a (0/0) | 78.18 % (240/307) | 47.22 % | 0 [0, 0] (n=631) | 77 % |
| 5% | 600 | 714 | 63.03 % [59.38 %, 66.67 %] | 68.19 % (313/459) | n/a (0/0) | 53.73 % (137/255) | 48.32 % | 0 [0, 0] (n=450) | 84 % |
| 5% | 1200 | 688 | 70.93 % [67.59 %, 74.27 %] | 72.10 % (323/448) | n/a (0/0) | 68.75 % (165/240) | 51.16 % | 0 [0, 0] (n=488) | 78 % |

**temporal split, detector xgb**

| alpha | users | attack sessions | deceived [95 % CI] | enabled-role attacks | disabled-role attacks | unauthenticated | full decoy (alpha/5) | median min to deception [95 % CI] | share deceived at/before first attack record |
|---|---|---|---|---|---|---|---|---|---|
| 1% | 120 | 724 | 53.18 % [49.72 %, 56.77 %] | 90.26 % (139/154) | 0.00 % (0/290) | 87.86 % (246/280) | 0.00 % | 0 [0, 0] (n=385) | 97 % |
| 1% | 300 | 887 | 75.54 % [72.72 %, 78.13 %] | 79.91 % (362/453) | 0.00 % (0/94) | 90.59 % (308/340) | 34.39 % | 0 [0, 0] (n=670) | 95 % |
| 1% | 600 | 750 | 90.53 % [88.13 %, 92.53 %] | 91.31 % (410/449) | n/a (0/0) | 89.37 % (269/301) | 52.40 % | 0 [0, 0] (n=679) | 95 % |
| 1% | 1200 | 693 | 89.03 % [86.72 %, 91.34 %] | 86.57 % (374/432) | n/a (0/0) | 93.10 % (243/261) | 59.16 % | 0 [0, 0] (n=617) | 93 % |
| 5% | 120 | 724 | 91.99 % [89.92 %, 93.78 %] | 95.86 % (417/435) | 0.00 % (0/9) | 88.93 % (249/280) | 53.18 % | 0 [0, 0] (n=666) | 96 % |
| 5% | 300 | 887 | 95.38 % [94.02 %, 96.62 %] | 95.80 % (524/547) | n/a (0/0) | 94.71 % (322/340) | 75.54 % | 0 [0, 0] (n=846) | 96 % |
| 5% | 600 | 750 | 97.33 % [96.13 %, 98.40 %] | 97.33 % (437/449) | n/a (0/0) | 97.34 % (293/301) | 90.53 % | 0 [0, 0] (n=730) | 94 % |
| 5% | 1200 | 693 | 97.40 % [96.25 %, 98.56 %] | 96.06 % (415/432) | n/a (0/0) | 99.62 % (260/261) | 89.03 % | 0 [0, 0] (n=675) | 94 % |

**temporal split, detector iforest**

| alpha | users | attack sessions | deceived [95 % CI] | enabled-role attacks | disabled-role attacks | unauthenticated | full decoy (alpha/5) | median min to deception [95 % CI] | share deceived at/before first attack record |
|---|---|---|---|---|---|---|---|---|---|
| 1% | 120 | 724 | 33.15 % [29.97 %, 36.60 %] | 79.87 % (123/154) | 0.00 % (0/290) | 41.79 % (117/280) | 0.00 % | 0 [0, 0] (n=240) | 79 % |
| 1% | 300 | 887 | 52.54 % [49.38 %, 55.81 %] | 74.39 % (337/453) | 0.00 % (0/94) | 37.94 % (129/340) | 7.89 % | 0 [0, 0] (n=466) | 82 % |
| 1% | 600 | 750 | 50.27 % [46.53 %, 53.87 %] | 63.70 % (286/449) | n/a (0/0) | 30.23 % (91/301) | 20.40 % | 0 [0, 0] (n=377) | 83 % |
| 1% | 1200 | 693 | 47.91 % [44.59 %, 52.09 %] | 58.33 % (252/432) | n/a (0/0) | 30.65 % (80/261) | 29.00 % | 0 [0, 0] (n=332) | 83 % |
| 5% | 120 | 724 | 75.41 % [72.24 %, 78.45 %] | 72.41 % (315/435) | 0.00 % (0/9) | 82.50 % (231/280) | 33.15 % | 0 [0, 0] (n=546) | 81 % |
| 5% | 300 | 887 | 75.31 % [72.49 %, 78.13 %] | 76.23 % (417/547) | n/a (0/0) | 73.82 % (251/340) | 52.54 % | 0 [0, 0] (n=668) | 81 % |
| 5% | 600 | 750 | 66.27 % [62.67 %, 69.74 %] | 65.48 % (294/449) | n/a (0/0) | 67.44 % (203/301) | 50.27 % | 0 [0, 0] (n=497) | 78 % |
| 5% | 1200 | 693 | 68.83 % [65.37 %, 72.15 %] | 60.88 % (263/432) | n/a (0/0) | 81.99 % (214/261) | 47.91 % | 0 [0, 0] (n=477) | 74 % |

## Full-decoy level (alpha_full = alpha / 5), legitimate sessions, random split, xgb

| alpha_full | users | legit sessions | rate [pooled CP] |
|---|---|---|---|
| 0.2% | 120 | 2403 | 0.00 % [0.00 %, 0.15 %] |
| 0.2% | 300 | 5973 | 0.00 % [0.00 %, 0.06 %] |
| 0.2% | 600 | 12067 | 0.06 % [0.02 %, 0.12 %] |
| 0.2% | 1200 | 24120 | 0.05 % [0.02 %, 0.08 %] |
| 1.0% | 120 | 2403 | 0.33 % [0.14 %, 0.65 %] |
| 1.0% | 300 | 5973 | 0.82 % [0.61 %, 1.08 %] |
| 1.0% | 600 | 12067 | 0.82 % [0.67 %, 1.00 %] |
| 1.0% | 1200 | 24120 | 0.82 % [0.71 %, 0.94 %] |

## CERT r4.2 (real-format event logs, local cache): per-role calibration counts

942 users, 678,294 legitimate sessions in the post-training half, 43 LDAP roles (counts only; from the signed cache of `ml/datasets/cert_sessions.py`, same 50 % period cut and 50/50 calibration split of the post-training sessions). Roles with fewer than 800 post-training sessions are pooled into `other_roles` by that experiment (5 roles; 1224 random-split calibration sessions in the pooled group).

Roles with at least 99 calibration sessions (finite threshold at alpha = 1 %): 41 of 43 (random split), 42 of 43 (temporal). At least 19 (alpha = 5 %): 43 (random), 43 (temporal).

| role | users | post-training legit sessions | calibration (random) | calibration (temporal) | pooled into other_roles by cert_sessions.py |
|---|---|---|---|---|---|
| Salesman | 136 | 108199 | 54040 | 53567 | no |
| Technician | 144 | 95464 | 47871 | 47517 | no |
| ProductionLineWorker | 173 | 93672 | 47049 | 46794 | no |
| ITAdmin | 33 | 31737 | 15941 | 16728 | no |
| SoftwareEngineer | 41 | 31576 | 15715 | 15939 | no |
| Scientist | 39 | 29861 | 15055 | 14779 | no |
| AdministrativeAssistant | 35 | 26094 | 12950 | 13232 | no |
| ComputerScientist | 28 | 22827 | 11277 | 11362 | no |
| Manager | 24 | 20464 | 10347 | 9921 | no |
| ElectricalEngineer | 26 | 20347 | 10069 | 9829 | no |
| Mathematician | 30 | 19936 | 10004 | 10488 | no |
| MechanicalEngineer | 24 | 19377 | 9721 | 9358 | no |
| ComputerProgrammer | 22 | 16850 | 8372 | 8376 | no |
| Physicist | 21 | 15175 | 7439 | 7888 | no |
| SystemsEngineer | 19 | 14168 | 6926 | 7070 | no |
| TestEngineer | 19 | 13034 | 6440 | 6670 | no |
| SecurityGuard | 15 | 11617 | 5827 | 5774 | no |
| HumanResourceSpecialist | 13 | 9974 | 4983 | 4995 | no |
| Director | 12 | 9929 | 5074 | 4786 | no |
| HardwareEngineer | 7 | 6313 | 3195 | 3141 | no |
| ChiefEngineer | 7 | 5934 | 2971 | 2879 | no |
| IndustrialEngineer | 7 | 5757 | 2944 | 2772 | no |
| FieldServiceEngineer | 5 | 5575 | 2765 | 2726 | no |
| VicePresident | 6 | 4848 | 2432 | 2359 | no |
| MaterialsEngineer | 8 | 4800 | 2442 | 2487 | no |
| PurchasingClerk | 5 | 4567 | 2208 | 2433 | no |
| LabManager | 6 | 4485 | 2256 | 2202 | no |
| AssemblySupervisor | 6 | 3853 | 1873 | 1852 | no |
| Statistician | 5 | 3102 | 1562 | 1672 | no |
| Attorney | 3 | 2418 | 1194 | 1164 | no |
| HealthSafetyEngineer | 3 | 2364 | 1171 | 1157 | no |
| NursePractitioner | 3 | 2349 | 1188 | 1149 | no |
| Accountant | 3 | 2002 | 1040 | 992 | no |
| Engineer | 3 | 1850 | 943 | 1020 | no |
| ComputerTrainer | 2 | 1806 | 924 | 863 | no |
| ManagementTrainer | 2 | 1634 | 803 | 799 | no |
| FinancialAnalyst | 1 | 1021 | 478 | 496 | no |
| InstructionalCoordinator | 2 | 881 | 447 | 480 | no |
| President | 1 | 734 | 377 | 352 | yes |
| Nurse | 1 | 733 | 367 | 356 | yes |
| TechnicalTrainer | 1 | 685 | 349 | 325 | yes |
| AdministrativeStaff | 1 | 202 | 97 | 202 | yes |
| unknown | 52 | 80 | 34 | 48 | yes |

## Findings

All numbers below are from the tables above (XGBoost detector unless stated; 8 seeds per size; 14 days at every size, nothing reduced). Synthetic data throughout.

1. **Random (exchangeable) split: the guarantee holds at every size and never shows a significant violation.** Overall legitimate-session deception at alpha = 1 %: 0.33 % (120 users), 0.82 % (300), 0.82 % (600), 0.82 % (1200); at alpha = 5 %: 4.45 %, 4.82 %, 4.43 %, 4.94 %. No role has a user-cluster interval wholly above alpha in any size. At 1200 users the 1 % rate is 0.71-0.94 % (CI), so the bound is met with the expected slight conservatism (finite-sample correction), not exceeded. The Isolation Forest gives the same picture.
2. **At 120 users the per-role gate is mostly switched off at alpha = 1 %, not violated.** Only nurse (about 120 calibration sessions) gets a finite threshold; doctor, admin, billing and it_staff (30-67 sessions) have tau = +inf in every seed (32 of 40 role-seeds disabled). There is no fallback to the pooled gate for a small staff role (only `unauthenticated` is pooled). The rate of 0.33 % therefore comes from one role; the guarantee holds vacuously for the other four. At 300 users, 13 of 40 role-seeds are still disabled (admin 8/8, billing 3/8, it_staff 2/8); from 600 users none are.
3. **The cost of too-small roles is lost detection.** Attack sessions deceived at alpha = 1 %: 49 % (120 users), 73 % (300), 87 % (600), 90 % (1200). Attacks that use a disabled role are never deceived (0 of 262 at 120 users, 0 of 104 at 300). At alpha = 5 % every role is enabled from 120 users and the rate is 90 % -> 98 %. Full decoys (alpha_full = alpha/5 = 0.2 %, needs about 499 sessions per role) are off everywhere at 120 users and reach 58 % of attacks at 1200 users.
4. **Minimum sessions per role.** A finite threshold needs n >= 99 at alpha = 1 % (n >= 19 at 5 %, n >= 499 at 0.2 %). By calibration size (random split, alpha = 1 %): below 99 the role is disabled (0 % deception); at 99-149 the realised rate is 1.07 % [0.74, 1.42 %], consistent with alpha but 52 % of individual role-calibration draws land above alpha and 14 % above 2 x alpha; from 250 sessions upward only 3 % of draws exceed 2 x alpha (0 % at 500+). So: about 100 sessions per role is where the guarantee starts to apply in expectation; about 250 or more is where a single calibration draw is reliably close to it. The same pattern holds at alpha = 5 % from about 20 sessions, with a looser tail. In this simulator that corresponds to roughly 120 users for nurse, 300 users for doctor/billing/it_staff, and 600 users for admin (the smallest role, 10 % of staff).
5. **Time-ordered calibration (earlier half calibrates, later half evaluates) violates the bound, and more users do not fix it.** Overall legitimate deception at alpha = 1 %: 0.25 % (120 users, mostly disabled), 1.06 %, 1.20 %, 1.24 % (CI [1.11, 1.37 %] at 1200 users, wholly above 1 %); at alpha = 5 %: 4.74 %, 6.03 %, 6.45 %, 5.88 %. Individual roles significantly above alpha: nurse and billing at 1200 users (1 %), nurse and doctor (5 %); in the 150+ sessions bins every bin is significantly above alpha. The excess is about 20-30 % relative and does not shrink with n, so it is a distribution shift between the calibration and evaluation days (the calibration period is the first half of the post-training week and the evaluation period includes the weekend; I did not isolate the cause), not a small-sample effect. This is the same limitation DECEPTION.md reports for time-ordered calibration, now shown to persist at 1200 users.
6. **Time to deception is not informative here:** the median is 0 minutes at every size, and 90-100 % of deceived attack sessions are deceived at or before their first attack record (the first record already scores above the threshold, or the session started earlier). The mean is within +/- 1.3 minutes. Detection speed does not change with population size; detection coverage does (point 3).
7. **CERT r4.2 (counts only, local cache, nothing downloaded):** 942 users with legitimate sessions, 678,294 post-training legitimate sessions, 43 LDAP roles. 41 roles have at least 99 calibration sessions (random split; 42 temporal) and all 43 have at least 19. The 5 roles that fall below 800 sessions and are pooled into `other_roles` by `cert_sessions.py` still have 34-377 calibration sessions each, but they have only 1-2 users each (the user-cluster tests are not available for them). So on CERT the per-role guarantee is not limited by role size; the open issues there are person-level dependence and drift, not calibration size.

## Caveats

- Simulated data written by the same author as the detectors; this tests the gate's mechanics, not real-world performance. Population size is the only thing varied; the role mix, shifts and behaviour model are fixed.
- Sessions of a user are dependent, and in the random split sessions of the same user appear in both calibration and evaluation (a user-disjoint split would be stricter and was not run). The user-cluster bootstrap accounts for dependence in the intervals, not in the split.
- The simulator's campaign count is fixed per 14 days (not scaled with users), so attack-session numbers (about 690-830 per size over 8 seeds) do not grow with population and the attack intervals do not tighten; the attacks are a smaller share of traffic at larger sizes.
- Detectors are fitted on at most 300,000 training rows at every size (the 120-user training period has fewer, the 1200-user one is subsampled), so detector strength is similar but not identical across sizes.
- Per-role cells have few sessions at small sizes; "roles above alpha" uses unadjusted 95 % intervals over many role/seed cells, so an occasional chance exceedance is expected; the time-ordered excess is consistent across sizes and both detectors, which is why it is reported as real.
- "Per-role guarantee holds" is judged in expectation over calibration draws and pooled over seeds. A single deployment's role can still sit above alpha (see the share of draws above alpha and 2 x alpha in point 4).
- Seed-level t-intervals use 8 seeds; the CERT counts use the same 50/50 split rule but not the per-seed splits of `cert_sessions.py`.


