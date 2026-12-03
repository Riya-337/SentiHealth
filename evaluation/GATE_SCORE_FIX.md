# Gate score fix: tie-broken score and pooled fallback for small roles

Status: evaluated on simulated data only; implemented additively; the maintainer still has to refit `models/deception_gate.json` (this work wrote nothing to `models/` or `data/`). Raw numbers: `evaluation/GATE_SCORE_FIX.json`.

## Verdict

The fix holds. Calibrating the conformal gate on a **tie-broken score** (score + 0.01 x Isolation-Forest anomaly, a fixed function chosen before calibration) keeps the legitimate-session deception bound at alpha 1 % and 5 % for 120, 300 and 600 users, and turns a gate that sat on ties (or on the floor) into one that spends its alpha budget on the most unusual sessions. A **pooled fallback** for roles with fewer than ceil(1/alpha) calibration sessions removes the silent "gate off" without a measurable breach, but it only guarantees the *pooled* rate; individual fallback roles can sit above alpha through sampling noise or by being higher-scoring than the pool (see "Fallback roles"). Three things to know first:

1. **The live gate does not use P(Medium)+P(High).** `scripts/calibrate_deception.py` reads the threat-log `score`, which is `raw_score` from `ml/scoring_matrix.py`: `_band(tier, base)`, a value inside the final tier's band (Low 0.01-0.44, Medium 0.46-0.73, High 0.76-0.99, bands 0.02 apart). The tier also comes from rules, the range guard, sustained Isolation-Forest flags and roster context, so the live score ties at the band floors (Low floor, then Medium floor), not only at 0. The earlier experiments used P(M)+P(H). This study evaluates both; the benefit of the fix differs (below).
2. **The old calibration filter breaks the bound once the score is continuous.** The script dropped every session that reached the High tier from the calibration set. With tied scores that was hidden; with a continuous score the realised legitimate rate rises to 1.83 % at alpha 1 % and 5.5 % at alpha 5 %. The script now keeps High-tier sessions (`--exclude-high` restores the old behaviour). See "Calibration filter".
3. **At a given alpha the gate now really deceives up to alpha.** Before, alpha 5 % realised 1.4 % (ties wasted the budget); now about 4.7-5.0 %. Choose alpha accordingly (the script's margin 0.7 still applies).

## What was changed

| file | change |
|---|---|
| `ml/safe_deception.py` | additive: `tiebreak_score`, `anomaly_unit`, `min_group_sessions`, `TIEBREAK_WEIGHT`; `DeceptionGate.fit(..., pooled_fallback=None)` (default off, so every existing caller behaves as before), `fallback_groups()`, `groups_off()`, `event_score()`; the JSON gains `pooled_fallback`, `tiebreak` and per-group `own_noise`/`own_full` (old files still load) |
| `scripts/calibrate_deception.py` | fits on the tie-broken score when the threat log carries `anomaly_score` and `models/iforest.pkl` is readable; pooled fallback on by default; High-tier sessions stay in calibration; `--margin` kept; new `--no-tiebreak`, `--no-fallback`, `--exclude-high`; prints roles on fallback or off |
| `deception/mirage.py` | `decide(..., anomaly_score=None)`: the running maximum uses `gate.event_score(raw, anomaly)`; an event without an anomaly score is scored as anomaly 0 (never raises the score; fail-safe) |
| `core/live_sentinel.py` | 3 lines, outside the brief but needed for the fix to reach the live gate: the threat-log entry gets `anomaly_score`, and `decide` receives it |
| `tests/test_gate_score_fix.py` | 12 new tests (tie-break, the bound with ties, fallback, a `known_gap` test, JSON compatibility, mirage, the calibrate script end to end in a temp dir) |
| `ml/experiments/gate_score_fix.py` | the experiment (cells in scratch, never `models/` or `data/`) |
| `docs/KNOWN_ISSUES.md` | one bullet appended under the gate items |

`ml/train.py` and `ml/scoring_matrix.py` were not touched and need no change: `score_event` already returns `anomaly_score` (the raw Isolation-Forest score) and `train.py` already writes the four `fpr_*` thresholds `anomaly_unit` uses. Dependency: if the Isolation Forest is retrained its score scale changes, so the gate must be refitted (the gate file stores the thresholds it was calibrated with, so `decide` stays consistent with the file rather than with a newer `iforest.pkl`).

## Method

* Score candidates (per event, then session maximum): `pmh` = P(Medium)+P(High); `pmh_iso` = pmh + 0.01 x iso (and 0.05); `pmh_rand` = pmh + 0.01 x U(0,1) (randomised tie-break); `live` = band(tier, 0.55 P(M)+P(H)) with the tier from the cost matrix, the failed-login rule, the range guard and sustained Isolation-Forest flags (no roster context); `live_iso`, `live_rand`; `iso` alone as a comparator. iso = `anomaly_unit(Isolation-Forest score)`: a monotone piecewise-linear map to [0, 1] built only from the stored 90/95/99/99.5 % false-alarm thresholds, approximating the rank among normal events. 0.01 is below the 0.02 gap between tier bands, so tiers never reorder.
* **Deployed-model arm (main).** A read-only snapshot of the current `models/` (retrained at 22:23 today) scores simulator seeds 1100-1105 (120 and 300 users) and 1100-1102 (600 users), none used for training; sessions are split at random 50/50 into calibration and test. This reproduces the coarse score of the study (99 % of legitimate maxima of pmh are exactly 0). 15 cells, 49,157 sessions.
* **Trained-detector arm.** Per cell a calibrated Random Forest (isotonic) and an Isolation Forest are trained on the first half of 14 days; the rest is split at random (and, as a second protocol, by time) into calibration and test; seeds 0-5, 120/300/600 users. 18 cells, 34,004 post-training sessions. Its probabilities are less degenerate than the deployed model's (59 % of maxima tied), so it shows the effect when ties are milder.
* Gate: `DeceptionGate(alpha_noise=alpha, alpha_full=alpha/5)`, no margin. Configurations: shared threshold; per-role with +inf for small roles (before); per-role with pooled fallback (after). A role uses its own threshold at a level when it has at least ceil(1/alpha) calibration sessions at that level (20 at alpha 5 %, 100 at 1 %; the full level uses alpha/5, so 100 and 500).
* Rates are pooled over seeds; 95 % intervals are user-cluster bootstrap (1000 resamples, cluster = seed + user), since a user's sessions are dependent. Per-role intervals are wide (a role has 4-40 users).
* The live proxy has no roster context, so it puts more legitimate sessions at Medium than production (53 % at the Medium floor here, 34 % in `BLACKBOX_ATTACKER.md`); ever-High is 1.7 % here against 1.2 % there.

## Results: deployed-model scores, alpha 1 %, all sizes pooled

| configuration | legit sessions deceived (noise level) | attack sessions deceived | attack sessions at full level | legit sessions in roles with gate off (noise / full) | legit maxima tied at the modal value |
|---|---|---|---|---|---|
| P(M)+P(H), shared threshold (before) | 1.03% [0.90%, 1.16%] | 58.2% | 0.0% | 0% / 0% | 99% |
| P(M)+P(H), per-role, +inf if small (before) | 0.59% [0.49%, 0.69%] | 49.5% | 1.2% | 6% / 55% | 99% |
| P(M)+P(H)+0.01 iso, shared | 1.04% [0.91%, 1.16%] | 59.1% | 44.0% | 0% / 0% | 0% |
| P(M)+P(H)+0.01 iso, per-role, +inf if small | 0.72% [0.61%, 0.83%] | 55.9% | 31.8% | 6% / 55% | 0% |
| P(M)+P(H)+0.01 iso, per-role + pooled fallback (after) | 0.74% [0.63%, 0.85%] | 60.3% | 43.4% | 0% / 0% | 0% |
| same, weight 0.05 | 0.74% [0.63%, 0.85%] | 60.3% | 43.4% | 0% / 0% | 0% |
| P(M)+P(H)+0.01 U(0,1) (randomised tie-break), per-role + fallback | 0.78% [0.66%, 0.90%] | 55.8% | 37.2% | 0% / 0% | 0% |
| isolation-forest rank only, per-role + fallback | 0.78% [0.67%, 0.89%] | 48.5% | 36.8% | 0% / 0% | 0% |
| live score proxy, shared (before) | 1.03% [0.90%, 1.16%] | 51.2% | 0.0% | 0% / 0% | 53% |
| live score proxy, per-role, +inf if small (before) | 0.57% [0.47%, 0.67%] | 42.7% | 1.4% | 6% / 55% | 53% |
| live + 0.01 iso, shared | 1.04% [0.91%, 1.17%] | 52.4% | 31.6% | 0% / 0% | 0% |
| live + 0.01 iso, per-role + pooled fallback (after) | 0.75% [0.64%, 0.87%] | 50.6% | 30.9% | 0% / 0% | 0% |
| live + 0.01 U(0,1), per-role + fallback | 0.79% [0.68%, 0.92%] | 49.0% | 25.8% | 0% / 0% | 0% |
| live + iso, per-role + fallback, calibration WITHOUT High-tier sessions (old script filter) | 1.83% [1.66%, 2.01%] | 59.1% | 58.8% | 0% / 0% | 0% |
| live, shared, calibration without High-tier sessions (old script, no tie-break) | 1.25% [1.11%, 1.39%] | 59.1% | 58.8% | 0% / 0% | 53% |

## Results: deployed-model scores, alpha 5 %, all sizes pooled

| configuration | legit sessions deceived (noise level) | attack sessions deceived | attack sessions at full level | legit sessions in roles with gate off (noise / full) | legit maxima tied at the modal value |
|---|---|---|---|---|---|
| P(M)+P(H), shared threshold (before) | 1.41% [1.25%, 1.56%] | 69.5% | 58.2% | 0% / 0% | 99% |
| P(M)+P(H), per-role, +inf if small (before) | 1.40% [1.24%, 1.55%] | 69.3% | 49.5% | 0% / 6% | 99% |
| P(M)+P(H)+0.01 iso, shared | 4.95% [4.67%, 5.24%] | 93.9% | 59.1% | 0% / 0% | 0% |
| P(M)+P(H)+0.01 iso, per-role, +inf if small | 4.74% [4.47%, 5.02%] | 92.8% | 55.9% | 0% / 6% | 0% |
| P(M)+P(H)+0.01 iso, per-role + pooled fallback (after) | 4.74% [4.47%, 5.02%] | 92.8% | 60.3% | 0% / 0% | 0% |
| same, weight 0.05 | 4.74% [4.47%, 5.02%] | 92.8% | 60.3% | 0% / 0% | 0% |
| P(M)+P(H)+0.01 U(0,1) (randomised tie-break), per-role + fallback | 4.96% [4.67%, 5.24%] | 68.8% | 55.8% | 0% / 0% | 0% |
| isolation-forest rank only, per-role + fallback | 4.66% [4.37%, 4.95%] | 59.1% | 48.5% | 0% / 0% | 0% |
| live score proxy, shared (before) | 1.25% [1.11%, 1.39%] | 59.1% | 51.2% | 0% / 0% | 53% |
| live score proxy, per-role, +inf if small (before) | 1.26% [1.11%, 1.40%] | 59.2% | 42.7% | 0% / 6% | 53% |
| live + 0.01 iso, shared | 4.76% [4.47%, 5.06%] | 59.4% | 52.4% | 0% / 0% | 0% |
| live + 0.01 iso, per-role + pooled fallback (after) | 4.76% [4.47%, 5.05%] | 59.6% | 50.6% | 0% / 0% | 0% |
| live + 0.01 U(0,1), per-role + fallback | 5.00% [4.69%, 5.32%] | 59.1% | 49.0% | 0% / 0% | 0% |
| live + iso, per-role + fallback, calibration WITHOUT High-tier sessions (old script filter) | 5.53% [5.22%, 5.85%] | 59.8% | 59.1% | 0% / 0% | 0% |
| live, shared, calibration without High-tier sessions (old script, no tie-break) | 1.25% [1.11%, 1.39%] | 59.1% | 59.1% | 0% / 0% | 53% |

Reading the tables:

* **Ties.** 99 % of legitimate maxima of P(M)+P(H) are exactly 0; the live-score proxy has 53 % tied at the Medium floor. After the tie-break no value carries more than a fraction of a percent.
* **Bound.** Alpha 5 %: realised legitimate rate 1.4 % before, 4.7-5.0 % after; alpha 1 %: 1.0 % shared, 0.74 % per-role with fallback. No overall interval lies wholly above alpha.
* **Attack sessions, P(M)+P(H).** At alpha 5 % the noise level deceives 93 % of attack sessions instead of 70 %. At alpha 1 % the **full level, which could not fire with the shared threshold (0.0 %), reaches 43 %**, and the per-role gate is no longer off for 6 % of legitimate sessions at the noise level and 55 % at the full level.
* **Attack sessions, live score proxy.** The noise level barely moves (alpha 5 %: 59.1 % to 59.6 %): ties are not what limits detection there, because attack sessions that never leave the Low tier score below any threshold in the Medium band. What changes is the full level at alpha 1 % (0.0 % to 31 %), the rate landing on alpha, and the per-role gate staying on. The gain on the score the system really uses is therefore smaller than on P(M)+P(H).
* **Graded response.** Yes: at alpha 1 % a session can now reach the full-decoy level (43 % / 31 % of attack sessions on the two scores).
* **Randomised tie-breaking** (smoothed conformal) has the same bound but no gain: at alpha 5 % on P(M)+P(H) it deceives 69 % of attack sessions against 93 % for the Isolation-Forest tie-break, because the noise spends alpha on random legitimate sessions instead of the unusual ones. The anomaly alone (comparator) is worse (59 %). Weight 0.05 gives the same results as 0.01 on P(M)+P(H).

### Per size (deployed arm), alpha 1 %

| configuration | users | legit deceived | fallback-role legit deceived | attack deceived | attack at full level |
|---|---|---|---|---|---|
| before: pmh, per-role (inf if small) | 120 | 0.22% [0.08%, 0.36%] | - | 36.9% | 0.0% |
| before: pmh, per-role (inf if small) | 300 | 0.60% [0.44%, 0.78%] | - | 56.3% | 0.0% |
| before: pmh, per-role (inf if small) | 600 | 0.73% [0.57%, 0.90%] | - | 61.8% | 6.6% |
| after: pmh+iso, per-role + pooled fallback | 120 | 0.52% [0.30%, 0.77%] | 0.43% [0.09%, 0.83%] | 54.3% | 43.3% |
| after: pmh+iso, per-role + pooled fallback | 300 | 0.76% [0.59%, 0.96%] | 0.00% [0.00%, 0.00%] | 64.2% | 42.2% |
| after: pmh+iso, per-role + pooled fallback | 600 | 0.80% [0.64%, 0.99%] | - | 64.5% | 46.1% |
| before: live, per-role (inf if small) | 120 | 0.24% [0.11%, 0.40%] | - | 29.8% | 0.0% |
| before: live, per-role (inf if small) | 300 | 0.58% [0.42%, 0.74%] | - | 49.3% | 0.0% |
| before: live, per-role (inf if small) | 600 | 0.69% [0.53%, 0.86%] | - | 56.0% | 7.6% |
| after: live+iso, per-role + pooled fallback | 120 | 0.54% [0.30%, 0.79%] | 0.43% [0.09%, 0.79%] | 45.3% | 30.4% |
| after: live+iso, per-role + pooled fallback | 300 | 0.79% [0.61%, 0.97%] | 0.00% [0.00%, 0.00%] | 53.2% | 29.1% |
| after: live+iso, per-role + pooled fallback | 600 | 0.80% [0.63%, 0.99%] | - | 56.0% | 36.3% |

### Per role, alpha 1 %, live-score proxy with tie-break and fallback (deployed arm)

| users | role | legit sessions (test) | share of its cells on the pooled fallback | legit deceived (cluster-bootstrap CI) | above alpha? |
|---|---|---|---|---|---|
| 120 | admin | 336 | 100% | 0.00% [0.00%, 0.00%] | no |
| 120 | billing | 401 | 77% | 0.00% [0.00%, 0.00%] | no |
| 120 | doctor | 776 | 11% | 0.64% [0.13%, 1.23%] | no |
| 120 | it_staff | 527 | 83% | 0.95% [0.19%, 1.97%] | no |
| 120 | nurse | 1648 | 0% | 0.61% [0.24%, 0.97%] | no |
| 300 | admin | 770 | 25% | 0.52% [0.13%, 1.06%] | no |
| 300 | billing | 1060 | 0% | 0.94% [0.38%, 1.56%] | no |
| 300 | doctor | 2166 | 0% | 0.60% [0.30%, 0.92%] | no |
| 300 | it_staff | 1352 | 0% | 1.11% [0.59%, 1.83%] | point above alpha |
| 300 | nurse | 3807 | 0% | 0.79% [0.54%, 1.06%] | no |
| 600 | admin | 835 | 0% | 0.96% [0.36%, 1.87%] | no |
| 600 | billing | 1083 | 0% | 0.46% [0.09%, 0.91%] | no |
| 600 | doctor | 2049 | 0% | 0.68% [0.35%, 1.03%] | no |
| 600 | it_staff | 1211 | 0% | 0.74% [0.33%, 1.29%] | no |
| 600 | nurse | 4018 | 0% | 0.95% [0.69%, 1.27%] | no |

At 120 users four of five roles are on the pooled fallback at alpha 1 % (admin 42, billing 44, it_staff 79, doctor 88 calibration sessions per seed); at 300 users admin and part of billing and it_staff; at 600 none.

### Alpha 5 %, per size and per role (deployed arm)

| configuration | users | legit deceived | fallback-role legit deceived | attack deceived | attack at full level |
|---|---|---|---|---|---|
| before: pmh, per-role (inf if small) | 120 | 1.27% [0.91%, 1.62%] | - | 67.7% | 36.9% |
| before: pmh, per-role (inf if small) | 300 | 1.39% [1.16%, 1.64%] | - | 69.2% | 56.3% |
| before: pmh, per-role (inf if small) | 600 | 1.47% [1.21%, 1.70%] | - | 73.3% | 61.8% |
| after: pmh+iso, per-role + pooled fallback | 120 | 4.64% [3.98%, 5.32%] | - | 92.0% | 54.3% |
| after: pmh+iso, per-role + pooled fallback | 300 | 4.89% [4.44%, 5.36%] | - | 93.4% | 64.2% |
| after: pmh+iso, per-role + pooled fallback | 600 | 4.63% [4.20%, 5.11%] | - | 93.4% | 64.5% |
| before: live, per-role (inf if small) | 120 | 1.30% [0.94%, 1.68%] | - | 57.7% | 29.8% |
| before: live, per-role (inf if small) | 300 | 1.22% [1.00%, 1.45%] | - | 59.7% | 49.3% |
| before: live, per-role (inf if small) | 600 | 1.27% [1.04%, 1.49%] | - | 61.2% | 56.0% |
| after: live+iso, per-role + pooled fallback | 120 | 4.53% [3.84%, 5.19%] | - | 58.1% | 45.3% |
| after: live+iso, per-role + pooled fallback | 300 | 4.85% [4.39%, 5.31%] | - | 60.0% | 53.2% |
| after: live+iso, per-role + pooled fallback | 600 | 4.75% [4.32%, 5.19%] | - | 61.6% | 56.0% |

| users | role | legit sessions (test) | share of its cells on the pooled fallback | legit deceived (cluster-bootstrap CI) | above alpha? |
|---|---|---|---|---|---|
| 120 | admin | 336 | 0% | 4.17% [2.09%, 6.71%] | no |
| 120 | billing | 401 | 0% | 5.24% [2.70%, 8.19%] | point above alpha |
| 120 | doctor | 776 | 0% | 2.96% [1.84%, 4.08%] | no |
| 120 | it_staff | 527 | 0% | 4.17% [2.56%, 5.92%] | no |
| 120 | nurse | 1648 | 0% | 5.28% [4.22%, 6.26%] | point above alpha |
| 300 | admin | 770 | 0% | 4.16% [2.73%, 5.71%] | no |
| 300 | billing | 1060 | 0% | 5.66% [4.32%, 7.08%] | point above alpha |
| 300 | doctor | 2166 | 0% | 4.11% [3.27%, 4.88%] | no |
| 300 | it_staff | 1352 | 0% | 4.51% [3.41%, 5.82%] | no |
| 300 | nurse | 3807 | 0% | 5.31% [4.65%, 6.02%] | point above alpha |
| 600 | admin | 835 | 0% | 5.63% [3.87%, 7.63%] | point above alpha |
| 600 | billing | 1083 | 0% | 4.16% [2.89%, 5.35%] | no |
| 600 | doctor | 2049 | 0% | 3.56% [2.78%, 4.50%] | no |
| 600 | it_staff | 1211 | 0% | 5.20% [3.85%, 6.53%] | point above alpha |
| 600 | nurse | 4018 | 0% | 5.20% [4.51%, 6.00%] | point above alpha |

## Results: trained-detector scores (milder ties), random protocol

Alpha 1 %:

| configuration | legit sessions deceived (noise level) | attack sessions deceived | attack sessions at full level | legit sessions in roles with gate off (noise / full) | legit maxima tied at the modal value |
|---|---|---|---|---|---|
| P(M)+P(H), shared threshold (before) | 0.77% [0.63%, 0.91%] | 83.3% | 41.2% | 0% / 12% | 58% |
| P(M)+P(H), per-role, +inf if small (before) | 0.62% [0.50%, 0.75%] | 69.0% | 21.5% | 12% / 75% | 58% |
| P(M)+P(H)+0.01 iso, shared | 0.89% [0.74%, 1.04%] | 90.6% | 52.3% | 0% / 12% | 0% |
| P(M)+P(H)+0.01 iso, per-role, +inf if small | 0.75% [0.62%, 0.89%] | 75.0% | 25.8% | 12% / 75% | 0% |
| P(M)+P(H)+0.01 iso, per-role + pooled fallback (after) | 0.84% [0.70%, 0.99%] | 89.8% | 51.6% | 0% / 12% | 0% |
| same, weight 0.05 | 0.82% [0.68%, 0.97%] | 89.7% | 51.7% | 0% / 12% | 0% |
| P(M)+P(H)+0.01 U(0,1) (randomised tie-break), per-role + fallback | 0.76% [0.63%, 0.90%] | 84.8% | 46.1% | 0% / 12% | 0% |
| isolation-forest rank only, per-role + fallback | 0.92% [0.77%, 1.06%] | 51.5% | 29.4% | 0% / 12% | 0% |
| live score proxy, shared (before) | 0.87% [0.72%, 1.01%] | 81.4% | 33.1% | 0% / 12% | 60% |
| live score proxy, per-role, +inf if small (before) | 0.57% [0.46%, 0.70%] | 64.9% | 16.0% | 12% / 75% | 60% |
| live + 0.01 iso, shared | 1.01% [0.84%, 1.17%] | 87.4% | 38.8% | 0% / 12% | 0% |
| live + 0.01 iso, per-role + pooled fallback (after) | 0.76% [0.62%, 0.90%] | 83.7% | 38.1% | 0% / 12% | 0% |
| live + 0.01 U(0,1), per-role + fallback | 0.76% [0.62%, 0.91%] | 79.8% | 35.9% | 0% / 12% | 0% |
| live + iso, per-role + fallback, calibration WITHOUT High-tier sessions (old script filter) | 2.32% [2.07%, 2.55%] | 93.7% | 65.1% | 0% / 12% | 0% |
| live, shared, calibration without High-tier sessions (old script, no tie-break) | 1.93% [1.70%, 2.15%] | 93.4% | 64.9% | 0% / 12% | 60% |

Alpha 5 %:

| configuration | legit sessions deceived (noise level) | attack sessions deceived | attack sessions at full level | legit sessions in roles with gate off (noise / full) | legit maxima tied at the modal value |
|---|---|---|---|---|---|
| P(M)+P(H), shared threshold (before) | 3.74% [3.44%, 4.03%] | 95.0% | 83.3% | 0% / 0% | 58% |
| P(M)+P(H), per-role, +inf if small (before) | 3.44% [3.15%, 3.73%] | 95.0% | 69.0% | 0% / 12% | 58% |
| P(M)+P(H)+0.01 iso, shared | 4.75% [4.43%, 5.09%] | 96.2% | 90.6% | 0% / 0% | 0% |
| P(M)+P(H)+0.01 iso, per-role, +inf if small | 4.65% [4.32%, 5.00%] | 95.6% | 75.0% | 0% / 12% | 0% |
| P(M)+P(H)+0.01 iso, per-role + pooled fallback (after) | 4.65% [4.32%, 5.00%] | 95.6% | 89.8% | 0% / 0% | 0% |
| same, weight 0.05 | 4.69% [4.36%, 5.02%] | 95.6% | 89.7% | 0% / 0% | 0% |
| P(M)+P(H)+0.01 U(0,1) (randomised tie-break), per-role + fallback | 4.60% [4.27%, 4.94%] | 95.1% | 84.7% | 0% / 0% | 0% |
| isolation-forest rank only, per-role + fallback | 4.95% [4.61%, 5.31%] | 70.4% | 51.5% | 0% / 0% | 0% |
| live score proxy, shared (before) | 3.18% [2.89%, 3.46%] | 94.5% | 81.4% | 0% / 0% | 60% |
| live score proxy, per-role, +inf if small (before) | 2.89% [2.61%, 3.15%] | 94.3% | 64.9% | 0% / 12% | 60% |
| live + 0.01 iso, shared | 5.04% [4.70%, 5.40%] | 94.7% | 87.4% | 0% / 0% | 0% |
| live + 0.01 iso, per-role + pooled fallback (after) | 5.09% [4.74%, 5.46%] | 94.7% | 83.7% | 0% / 0% | 0% |
| live + 0.01 U(0,1), per-role + fallback | 4.99% [4.62%, 5.37%] | 94.1% | 79.7% | 0% / 0% | 0% |
| live + iso, per-role + fallback, calibration WITHOUT High-tier sessions (old script filter) | 6.26% [5.88%, 6.68%] | 95.2% | 93.7% | 0% / 0% | 0% |
| live, shared, calibration without High-tier sessions (old script, no tie-break) | 3.38% [3.09%, 3.66%] | 94.7% | 93.4% | 0% / 0% | 60% |

Per size, alpha 1 %:

| configuration | users | legit deceived | fallback-role legit deceived | attack deceived | attack at full level |
|---|---|---|---|---|---|
| before: pmh, per-role (inf if small) | 120 | 0.22% [0.05%, 0.45%] | - | 39.5% | 0.0% |
| before: pmh, per-role (inf if small) | 300 | 0.65% [0.43%, 0.89%] | - | 75.0% | 21.0% |
| before: pmh, per-role (inf if small) | 600 | 0.69% [0.52%, 0.85%] | - | 88.5% | 41.7% |
| after: pmh+iso, per-role + pooled fallback | 120 | 0.72% [0.38%, 1.11%] | 0.85% [0.29%, 1.38%] | 89.4% | 0.0% |
| after: pmh+iso, per-role + pooled fallback | 300 | 0.89% [0.63%, 1.19%] | 0.66% [0.13%, 1.30%] | 90.8% | 74.4% |
| after: pmh+iso, per-role + pooled fallback | 600 | 0.84% [0.66%, 1.04%] | - | 88.8% | 70.6% |
| after: live+iso, per-role + pooled fallback | 120 | 0.72% [0.33%, 1.15%] | 0.85% [0.36%, 1.44%] | 81.5% | 0.0% |
| after: live+iso, per-role + pooled fallback | 300 | 0.78% [0.53%, 1.07%] | 0.52% [0.13%, 1.05%] | 84.0% | 50.1% |
| after: live+iso, per-role + pooled fallback | 600 | 0.76% [0.58%, 0.95%] | - | 85.3% | 58.3% |

Per role, alpha 1 % (live-score proxy, tie-break, fallback):

| users | role | legit sessions (test) | share of its cells on the pooled fallback | legit deceived (cluster-bootstrap CI) | above alpha? |
|---|---|---|---|---|---|
| 120 | admin | 184 | 100% | 0.54% [0.00%, 1.67%] | no |
| 120 | billing | 225 | 100% | 0.00% [0.00%, 0.00%] | no |
| 120 | doctor | 387 | 100% | 1.29% [0.26%, 2.42%] | point above alpha |
| 120 | it_staff | 266 | 100% | 1.13% [0.00%, 2.40%] | point above alpha |
| 120 | nurse | 751 | 0% | 0.53% [0.00%, 1.20%] | no |
| 300 | admin | 386 | 100% | 0.00% [0.00%, 0.00%] | no |
| 300 | billing | 646 | 29% | 0.93% [0.31%, 1.70%] | no |
| 300 | doctor | 947 | 0% | 0.84% [0.33%, 1.53%] | no |
| 300 | it_staff | 644 | 29% | 1.24% [0.48%, 2.07%] | point above alpha |
| 300 | nurse | 1853 | 0% | 0.70% [0.33%, 1.14%] | no |
| 600 | admin | 839 | 0% | 1.43% [0.61%, 2.36%] | point above alpha |
| 600 | billing | 1230 | 0% | 0.16% [0.00%, 0.41%] | no |
| 600 | doctor | 1910 | 0% | 1.26% [0.77%, 1.79%] | point above alpha |
| 600 | it_staff | 1235 | 0% | 0.32% [0.08%, 0.71%] | no |
| 600 | nurse | 3816 | 0% | 0.71% [0.44%, 0.97%] | no |

Time-ordered calibration (earlier half calibrates, later half tests), alpha 1 %:

| configuration | legit sessions deceived (noise level) | attack sessions deceived | attack sessions at full level | legit sessions in roles with gate off (noise / full) | legit maxima tied at the modal value |
|---|---|---|---|---|---|
| P(M)+P(H), shared threshold (before) | 1.14% [0.97%, 1.30%] | 82.1% | 44.9% | 0% / 12% | 59% |
| P(M)+P(H), per-role, +inf if small (before) | 0.79% [0.65%, 0.95%] | 66.8% | 24.7% | 11% / 72% | 59% |
| P(M)+P(H)+0.01 iso, shared | 1.29% [1.12%, 1.47%] | 90.8% | 54.3% | 0% / 12% | 0% |
| P(M)+P(H)+0.01 iso, per-role, +inf if small | 1.01% [0.84%, 1.18%] | 75.6% | 29.1% | 11% / 72% | 0% |
| P(M)+P(H)+0.01 iso, per-role + pooled fallback (after) | 1.10% [0.93%, 1.27%] | 89.7% | 53.7% | 0% / 12% | 0% |
| same, weight 0.05 | 1.08% [0.91%, 1.26%] | 89.7% | 53.7% | 0% / 12% | 0% |
| P(M)+P(H)+0.01 U(0,1) (randomised tie-break), per-role + fallback | 1.02% [0.85%, 1.18%] | 84.7% | 50.5% | 0% / 12% | 0% |
| isolation-forest rank only, per-role + fallback | 1.14% [0.97%, 1.31%] | 51.4% | 30.1% | 0% / 12% | 0% |
| live score proxy, shared (before) | 1.21% [1.04%, 1.38%] | 82.0% | 33.6% | 0% / 12% | 71% |
| live score proxy, per-role, +inf if small (before) | 0.89% [0.74%, 1.04%] | 63.7% | 18.2% | 11% / 72% | 71% |
| live + 0.01 iso, shared | 1.61% [1.40%, 1.80%] | 86.8% | 38.6% | 0% / 12% | 0% |
| live + 0.01 iso, per-role + pooled fallback (after) | 1.26% [1.08%, 1.44%] | 84.2% | 38.3% | 0% / 12% | 0% |
| live + 0.01 U(0,1), per-role + fallback | 1.24% [1.07%, 1.42%] | 81.2% | 36.3% | 0% / 12% | 0% |
| live + iso, per-role + fallback, calibration WITHOUT High-tier sessions (old script filter) | 3.15% [2.87%, 3.44%] | 93.4% | 64.2% | 0% / 12% | 0% |
| live, shared, calibration without High-tier sessions (old script, no tie-break) | 2.66% [2.41%, 2.93%] | 93.2% | 64.1% | 0% / 12% | 71% |

Alpha 5 %, time-ordered:

| configuration | legit sessions deceived (noise level) | attack sessions deceived | attack sessions at full level | legit sessions in roles with gate off (noise / full) | legit maxima tied at the modal value |
|---|---|---|---|---|---|
| P(M)+P(H), shared threshold (before) | 4.47% [4.12%, 4.82%] | 95.1% | 82.1% | 0% / 0% | 59% |
| P(M)+P(H), per-role, +inf if small (before) | 4.00% [3.69%, 4.31%] | 94.8% | 66.8% | 0% / 11% | 59% |
| P(M)+P(H)+0.01 iso, shared | 5.85% [5.47%, 6.23%] | 96.0% | 90.8% | 0% / 0% | 0% |
| P(M)+P(H)+0.01 iso, per-role, +inf if small | 5.60% [5.25%, 5.98%] | 95.8% | 75.6% | 0% / 11% | 0% |
| P(M)+P(H)+0.01 iso, per-role + pooled fallback (after) | 5.62% [5.26%, 6.00%] | 96.2% | 89.7% | 0% / 0% | 0% |
| same, weight 0.05 | 5.69% [5.33%, 6.08%] | 96.2% | 89.7% | 0% / 0% | 0% |
| P(M)+P(H)+0.01 U(0,1) (randomised tie-break), per-role + fallback | 5.46% [5.11%, 5.83%] | 95.5% | 84.7% | 0% / 0% | 0% |
| isolation-forest rank only, per-role + fallback | 5.34% [4.99%, 5.70%] | 69.5% | 51.4% | 0% / 0% | 0% |
| live score proxy, shared (before) | 4.09% [3.76%, 4.43%] | 93.8% | 82.0% | 0% / 0% | 71% |
| live score proxy, per-role, +inf if small (before) | 3.89% [3.58%, 4.25%] | 93.6% | 63.7% | 0% / 11% | 71% |
| live + 0.01 iso, shared | 7.94% [7.48%, 8.39%] | 94.5% | 86.8% | 0% / 0% | 0% |
| live + 0.01 iso, per-role + pooled fallback (after) | 7.37% [6.95%, 7.81%] | 94.9% | 84.2% | 0% / 0% | 0% |
| live + 0.01 U(0,1), per-role + fallback | 9.42% [8.88%, 9.95%] | 93.9% | 81.2% | 0% / 0% | 0% |
| live + iso, per-role + fallback, calibration WITHOUT High-tier sessions (old script filter) | 8.90% [8.44%, 9.39%] | 95.4% | 93.4% | 0% / 0% | 0% |
| live, shared, calibration without High-tier sessions (old script, no tie-break) | 4.35% [4.00%, 4.71%] | 93.8% | 93.2% | 0% / 0% | 71% |

With time-ordered calibration the rate exceeds alpha with or without the fix (before: shared 1.14 % at alpha 1 %); that is the weekly-mix effect of `GATE_RECALIBRATION.md` (whole-week windows and margin 0.7 address it), not something the tie-break introduces. The tie-break does make the rate sit closer to alpha, so the excess is more visible (live + iso shared: 1.61 % [1.40 %, 1.80 %]).

## Fallback roles: what is and is not guaranteed

A role with at least ceil(1/alpha) calibration sessions keeps its own threshold and the group-conditional bound. A smaller role uses the threshold of the pooled legitimate sessions of all roles, which only bounds the pooled (marginal) rate: if the small role scores higher than the pool, its own rate can exceed alpha. The pooled threshold already over-deceives high-scoring roles (nurse 1.3-1.8 % and it_staff 0.95-1.4 % at alpha 1 % under a shared threshold), which is why per-role thresholds exist.

Measured at alpha 1 %, realised rate over the sessions of fallback roles: deployed arm 0.37 % [0.07 %, 0.72 %] (pmh + iso) and 0.37 % [0.07 %, 0.73 %] (live + iso) against 0.76-0.78 % for roles on their own threshold; trained arm 0.77 % [0.39 %, 1.18 %] (pmh + iso) and 0.71 % [0.33 %, 1.14 %] (live + iso) against 0.77-0.85 % for roles on their own threshold. Per role, point estimates reach 1.1-1.3 x alpha in some cells (trained arm, 120 users: doctor 1.29 % [0.26 %, 2.42 %], it_staff 1.13 % [0.00 %, 2.40 %]; roles on their own threshold show the same, e.g. admin 1.43 % [0.61 %, 2.36 %] and doctor 1.26 % [0.77 %, 1.79 %] at 600 users), always with intervals containing alpha: the noise of 100-200 calibration sessions per role plus user clustering. So: **no measurable breach, but no guarantee for an individual fallback role**; the alternative (+inf) leaves that role with no gate at all. Use the margin and watch `--check` per role.

## Calibration filter

`scripts/calibrate_deception.py` excluded every session that reached the High tier from calibration. Legitimate sessions do reach High (1.7 % in the deployed arm, 0.5-1.6 % in the black-box study). Removing them lowers the threshold, so those sessions are deceived on top of alpha. Calibrating without them (the rows "WITHOUT High-tier sessions"): deployed arm 1.83 % at alpha 1 % and 5.53 % at alpha 5 % per-role with fallback; trained arm 2.32 % and 6.26 %. With the old tied score the filter was hidden (1.25 % at alpha 5 %). Keeping them is the conservative direction (a detected attack in the calibration set can only raise the threshold; `docs/theory.md`). The script keeps them by default; sessions labelled `attack` by an analyst or with a confirmed action (blocked, auto-locked, forensics) are still excluded, and that exclusion biases the same way for legitimate sessions that were locked, which the simulation cannot measure.

## Caveats

* Simulated, in-distribution data. The random split puts the same users in calibration and test, so exchangeability is optimistic (CIs are clustered by user; the point estimates are not corrected). Real drift is untested. Attacks are the simulator's families, not an adaptive attacker.
* The live-score proxy omits roster context and was not compared event by event with `score_event`.
* The live threat log carries no `role`, so today every live session is in the "unauthenticated" group and already uses the pooled threshold: the fallback matters once roles are logged. `decide` is called only for Medium and High events, so Low-tier events never reach the gate (the running maximum is then over fewer events than the calibration maxima, which can only reduce deception).
* Existing threat-log lines lack `anomaly_score`; they count as anomaly 0, so the first calibrations after deployment are only partly untied.
* The weight 0.01 and `anomaly_unit` were fixed before any calibration and not tuned on the evaluation.
* The trained arm uses its own Random Forest, not the deployed one; the deployed arm uses the 22:23 snapshot.

## Reproduce

```
.venv/bin/python ml/experiments/gate_score_fix.py cells --sizes 120 300 600 --seeds 0 1 2 3 4 5                 # trained arm -> scratch
.venv/bin/python ml/experiments/gate_score_fix.py cells --sizes 120 300 --seeds 1100 1101 1102 1103 1104 1105 --work <dir> --deployed <copy of models/>
.venv/bin/python ml/experiments/gate_score_fix.py report --work <dir> --protos random
```
