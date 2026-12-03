# Gate recalibration: why time-ordered calibration exceeds alpha, and a policy that fixes it

Generated 2026-12-02 by scratch scripts in /private/tmp/claude-501/gaterecal/ (results in `GATE_RECALIBRATION.json`). **Synthetic data** (ml/simulate_events.py). 600 users, 28 days, seeds 0-3 (4 seeds, not 8, for time; simulation starts Monday 2025-03-03). Detectors (XGBoost, Isolation Forest) train on days 0-6 only; sessions starting on days 7-27 are scored and are the only ones used for calibration or evaluation. Rates are over legitimate sessions "ever deceived" (session maximum above tau), with **user-cluster bootstrap 95 % CIs** (cluster = seed/user). XGBoost numbers are quoted unless noted; Isolation Forest gave the same picture (in the JSON). Day-type in the analysis: `weekday` = Mon-Fri, session start 07:00-18:59 UTC; `off` = weekend or night (about 40 % of sessions; 59 % for nurses/doctors, 3-6 % for admin/billing/it_staff). The simulator does not give the analysis the user's roster, so off-shift is approximated by the clock.

## 1. Cause

| calibration -> evaluation (per-role tau, XGBoost) | alpha 1 % | alpha 5 % |
|---|---|---|
| random 50/50 split of days 7-27 (exchangeable) | 0.95 % [0.81, 1.09] | 4.79 % [4.46, 5.12] |
| full week d7-13 -> d14-27 | 0.94 % [0.82, 1.08] | 5.16 % [4.87, 5.48] |
| Mon-Thu d7-10 -> d14-27 | 0.92 % [0.80, 1.05] | 5.82 % [5.49, 6.17] |
| Mon-Thu d7-10 -> Fri-Sun d11-13 (the original layout) | 0.88 % [0.57, 1.17] | 7.39 % [6.52, 8.35] |
| weekday-daytime d7-13 -> weekday-daytime d14-27 (same day-type, later in time) | 0.93 % [0.79, 1.09] | 4.82 % [4.47, 5.22] |
| weekday-daytime d7-13 -> off-hours d14-27 | 3.70 % [3.29, 4.12] | 11.47 % [10.79, 12.20] |
| random split, weekday-daytime only / off-hours only | 0.97 / 1.01 % | 5.25 / 5.10 % |

Findings:
* **It is day-type composition, not time drift.** Within one day-type the guarantee holds whether the split is random or time-ordered (rows 5 and 7: 0.93-1.01 % and 4.8-5.3 %). The excess appears only when the evaluation mix of day-types differs from the calibration mix. Weekday-daytime calibration applied to off-hours sessions gives 3.7x alpha at 1 % and 2.3x at 5 %.
* **Weekend/off-hours sessions have systematically higher maxima.** With a full-week calibration, realised rate by day of week at alpha 5 %: Mon-Fri 3.9-5.1 %, Sat 9.5 %, Sun 10.7 % (alpha 1 %: Sun 1.95 %); weekday-daytime 3.6 %, off-hours 7.7 %. Off-hours 99th percentile of the per-session maximum is higher for doctors (0.50 vs 0.01) and nurses (0.25 vs 0.15). The marginal rate is conservative on weekdays and anti-conservative off-hours; it averages to roughly alpha only when the mix matches the calibration mix. The same asymmetry appears under a random split (3.5 % vs 6.9 % at 5 %): that is a conditional, not a marginal, violation.
* **I could not reproduce the headline 1.24 % at alpha 1 % in this setup.** With 600 users and a Mon-Thu or full-week calibration the overall rate at 1 % is 0.9 % (inside or below alpha). At 5 % the Mon-Thu calibration is above alpha (5.82 %, CI above 5 %) and the Fri-Sun-only slice is 7.4 %. So the earlier excess is explained by calibrating on Mon-Thu and evaluating on a later period with a different weekday/weekend mix (and the final days being weekend-heavy), plus ordinary noise at 1 % (an excess of 0.2 points is within a few role-seeds' sampling error); it is not a trend over weeks (weekday-daytime rate in week 2 vs week 3: 0.55 % / 0.52 % at 1 %, 3.4 % / 3.7 % at 5 %).
* Per role the full-week fixed rates are 0.7-1.4 % at 1 % (doctor 1.37 % highest) and 3.9-5.9 % at 5 % (nurse 5.88 %); the random split gives 0.5-1.4 % and 3.7-5.4 %. Roles are noisy; day-type is the systematic part.

## 2. Policies (evaluation on days 14-27 after the calibration window, per-seed fits)

Calibration window available: days 7-13 at the first refit (day 14) and days 7-20 at the second (day 21), so 14-day windows only differ from 7-day ones in the last week. This is a limitation of 28 days.

alpha 1 % (XGBoost; legit rate [CI]; weekday-daytime / off-hours rate; attack-session deception; roles gate-off share)

| policy | legit overall | weekday / off | attack (staff-role) | gate off |
|---|---|---|---|---|
| A0 fixed, week d7-13 (baseline) | 0.94 % [0.82, 1.08] | 0.54 / 1.59 | 87.7 % (86.6) | 0 |
| A1 fixed, Mon-Thu d7-10 | 0.92 % [0.80, 1.05] | 0.56 / 1.50 | 87.1 % | 0 |
| B7 rolling weekly, 7 d, role | 0.97 % [0.84, 1.10] | 0.57 / 1.61 | 87.3 % | 0 |
| B14 rolling, 14 d, role | 1.01 % [0.87, 1.15] | - | 88.0 % | 0 |
| C7 rolling 7 d, role x daytype | 1.04 % [0.91, 1.17] | 0.88 / 1.28 | 87.1 % | 0 |
| C14 rolling 14 d, role x daytype | 1.11 % [0.99, 1.26] (1 role above) | 0.96 / 1.36 | 88.1 % | 0 |
| D7 rolling 7 d, role, margin 0.7 | 0.71 % [0.60, 0.82] | 0.37 / 1.26 | 84.7 % | 0 |
| CD14 rolling 14 d, role x daytype, margin 0.85 | - | 0.78 / 1.09 | 85.1 % | 0 |
| **CD14 rolling 14 d, role x daytype, margin 0.7** | 0.68 % [0.58, 0.79] | 0.58 / 0.83 | 84.1 % (81.5) | 0 |
| E1 recency weights (half-life 7 d), 14 d | 0.91 % [0.78, 1.03] | - | 87.1 % | 0 |
| E2 ACI daily, 7 d (gamma 0.3, alpha_t in [0.2, 1] alpha) | 0.80 % [0.68, 0.92] | - | 85.2 % | 1.7 % of sessions |

alpha 5 %

| policy | legit overall | weekday / off / weekend | attack (staff-role) | gate off |
|---|---|---|---|---|
| A0 fixed, week | 5.16 % [4.87, 5.48] (1 role above) | 3.57 / 7.71 / 10.10 | 96.4 % (96.4) | 0 |
| A1 fixed, Mon-Thu | 5.82 % [5.49, 6.17] (2 roles above) | 4.03 / 8.69 / 11.59 | 96.7 % | 0 |
| B7 rolling, 7 d, role | 5.11 % [4.81, 5.42] | 3.62 / 7.48 / 9.59 | 96.2 % | 0 |
| B14 rolling, 14 d, role | 5.13 % [4.83, 5.44] (1 role above) | - | 96.2 % | 0 |
| C7 role x daytype | 5.20 % [4.90, 5.53] | 4.93 / 5.63 / 7.20 | 95.9 % | 0 |
| C14 role x daytype | 5.13 % [4.83, 5.44] | 4.89 / 5.51 / 7.40 | 95.0 % | 0 |
| D7 role, margin 0.7 | 3.60 % [3.36, 3.89] | 2.44 / 5.46 / 6.86 | 94.8 % | 0 |
| CD14 role x daytype, margin 0.85 | - | 4.20 / 4.68 / 6.05 | 94.8 % | 0 |
| **CD14 role x daytype, margin 0.7** | 3.66 % [3.42, 3.94] | 3.48 / 3.96 / 4.93 | 94.5 % | 0 |
| E1 recency weights | 4.85 % [4.55, 5.16] | - | 96.0 % | 0 |
| E2 ACI | 4.22 % [3.95, 4.53] | - | 96.1 % | 0 |

Observations:
* **Rolling recalibration alone does nothing for this problem** (B7/B14 = A0): the simulator is stationary week to week, so there is no drift for the schedule to track. Its value is protection against real drift, which this data cannot show; it is cheap, so keep it, but do not read the numbers as evidence that it helps.
* **Window length matters only through coverage of the weekly cycle.** A window with only Mon-Thu daytime sessions is the failure case; the 4-day window B4 (Thu-Sun) happened to be conservative (0.75 % / 4.65 %) because it over-represents weekend. A full week is the minimum.
* **Role x day-type cells fix the conditional excess**, not the marginal one: off-hours 7.7 % -> 5.6 % and weekend 10.1 % -> 7.2 % at alpha 5 % (C7), weekday cell goes 3.6 % -> 4.9 %. With the cells the tail is not concentrated in off-hours any more. A small excess stays: weekend 7.2-7.4 % at alpha 5 % (CI not computed per cell, but the off-hours/weekend clock proxy is coarse: a weekend day shift nurse and a Saturday 03:00 session share a cell; a roster-based "off-shift" label should be tried), and 1.28-1.36 % off-hours at alpha 1 %.
* **The margin closes what is left.** alpha_eff = 0.7 alpha with cells gives weekend 4.93 % (alpha 5 %) and 0.91 % (alpha 1 %), off-hours 3.96 % / 0.83 %, every well-populated role x day-type cell below alpha (worst cell 0.63 % at 1 %, 4.1 % at 5 %). Price: marginal rate 0.68 % / 3.66 % (conservative by 25-30 %) and attack-session deception down by about 3-4 points at 1 % (87.7 -> 84.1) and 2 points at 5 % (96.4 -> 94.5). The margin 0.85 leaves weekend at 6.05 % / 1.08 %, so it is not enough.
* Weighted conformal (E1) and ACI (E2) are no better than cells: E1 only reweights time, E2 reduces the overall rate by shrinking alpha_t but does not address day-type, and it switches roles off 1.7 % of the time at 1 %. Daily recalibration (E1d: 0.95 % / 5.08 %) is the same as weekly.
* Gate-off share was 0 for every policy except ACI at 600 users (all five roles have >= 270 legitimate sessions per week; the margin raises the minimum from 99 to 142 sessions at alpha 1 %). Role x day-type cells with too few sessions (admin/billing/it_staff off-hours: about 5-35 sessions per 3 weeks) fall back to the role threshold, so the weekend cell for those roles is not separately controlled.

Calibration data needed: minimum ceil(1/alpha_eff) - 1 sessions per cell: 142 per cell at alpha 1 % with margin 0.7, 27 at 5 %. At 600 users the legitimate sessions per week are about 1270 nurse, 626 doctor, 279 admin, 422 billing, 401 it_staff, so the 14-day window (about 2 weeks) gives cells for nurse and doctor (both day-types) and weekday cells for the others; at 120 users every role except nurse is below 142 even at the role level, so the gate is off for it (as in GATE_SCALING.md). The policy needs a 7-day minimum span.

## 3. Verdict

* The bound was not "violated by drift" in this simulator; it is violated conditionally by day-type mix. The marginal guarantee holds when the calibration set contains weekdays, nights and weekends in the proportions in which they will be evaluated; calibrating on Mon-Thu breaks that.
* **Recommended policy: rolling 14-day window (never under 7 days of span), refit weekly, thresholds per role x day-type with fallback to the role threshold (then off), alpha_eff = 0.7 alpha.** It restores the bound per day-type and per well-populated cell at 1 % and 5 % in these data (weekend 0.91 % / 4.93 %), at the cost described above. Without the margin a small conditional excess remains (weekend 7.2-7.4 % at 5 %, 1.3 % off-hours at 1 %). I do not claim the bound for cells with too few sessions or for a real drift; recalibration plus `monitor()` is the only guard there.

## 4. Caveats
* Synthetic, stationary-week simulator; no real drift, so rolling/ACI/weighting could not show benefit. 4 seeds, 28 days; the 1.24 % headline did not reproduce (0.9-1.0 %), so quantitative claims at 1 % rest on rates near 1 % with CIs of about 0.2 points.
* Session-level evaluation; per-role bootstrap uses 500 resamples (overall 1000); CIs are not multiplicity-corrected. Attack-session deception counts a session whose maximum exceeds tau at any time, not time to deception; unauthenticated attackers use the pooled threshold.
* The day-type uses the UTC clock; real deployments should check local time zone and roster. Evaluated day-types were weekday-daytime vs off only.

## 5. Files and wiring
New: `ml/gate_policy.py`, `tests/test_gate_policy.py` (17 tests, pass: `.venv/bin/python -m pytest tests/test_gate_policy.py -q`), this report and its JSON. No existing file was edited.

Wiring (maintainer):
1. Each week (or when `recalibration_due(last_fit, now, cfg, recent_legit_deceived)["due"]`), build session arrays (start, whole-session max, role, legitimate flag, trained_on flag) and call `gate = fit_policy_gate(starts, session_max, roles, now, PolicyConfig(alpha_noise=0.01), is_legit=..., trained_on=...)`. Catch `InsufficientCalibrationError` and keep the previous gate (or none).
2. At decision time pick the gate by the session start: `dg = gate.to_deception_gate(str(day_type(start)))` then use the existing `dg.level(running_max, role)` / `decide_sessions`; or call `gate.level(running_max, role, daytype)` directly. Persist `gate.summary()` next to the existing gate JSON.
3. Keep `safe_deception.monitor` on verified-legitimate sessions and pass its outcome to `recalibration_due`.
