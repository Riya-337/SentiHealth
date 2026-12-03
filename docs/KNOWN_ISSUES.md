# Known issues and what was done about them

Status as of 2026-12-02, after the final fix round. Everything on the original review list is fixed on the branch
`fix/hardening-and-demo` unless it appears under "Open". All measurements are on simulated data unless stated; see the
README's Limitations.

## Open (nothing below blocks a demo; the first three block a claim of real-world performance)

1. **No real hospital data.** OpenEMR traffic comes from scripted staff and invented patients (12 staff, 242 steady-state
   staff events). Settings that depend on traffic volume (the range guard, the sustained-flag counts, the Isolation-Forest
   thresholds) come from the simulator and must be re-derived on a site's own logs.
2. **The live deception gate is off until it has data.** `models/deception_gate.json` has an infinite threshold until about
   99 verified-legitimate sessions per role exist (about 142 with the default 0.7 margin). The live threat log has no roles,
   so only the pooled threshold applies. Refit it with `scripts/calibrate_deception.py` after enough threat-log lines with
   `anomaly_score` exist, and after any Isolation-Forest retrain.
3. **Time-ordered calibration exceeds alpha slightly**, mostly because weekend and off-hours sessions have higher maxima than
   the weekday sessions calibrated on (`evaluation/GATE_RECALIBRATION.md`). Role x day-type groups plus a 0.7 margin close it
   in simulation; only the margin is wired into the live calibration script. `ml/gate_policy.py` (tested) holds the full
   policy but is not connected, because the live log has no roles. Real drift is untested.
4. **The slow stolen login reaches only Medium on OpenEMR** (4 charts a minute for 10 minutes; it stays under the volume
   guard). Medium means restrict and alert an analyst. Sustained flags delay the first Medium of the other attacks by
   19-40 s.
5. **A black-box attacker still keeps part of its yield.** With 200-2000 queries and only an alarm/no-alarm answer it keeps
   about 13-30 % of the loud attack's yield undetected (roughly 50-195 reads per hour on a nurse account, several times a
   nurse's normal rate) and is alarmed in 37-73 % of re-runs; the best probe ever seen kept 44 %
   (`evaluation/BLACKBOX_ATTACKER.md`, after the scoring fix). The attacker is weak (14 parameters, binary feedback), so this is
   a lower bound on what a smart attacker can do.
6. **Fallback roles have no per-role guarantee.** Roles with too few calibration sessions use the pooled threshold, which
   bounds only the pooled rate; in simulation individual roles reach 1.1-1.4 x alpha with every interval still containing
   alpha (`evaluation/GATE_SCORE_FIX.md`).
7. **Random Forest vs XGBoost: no reliable difference** (`evaluation/RF_VS_XGB.md`, `MODEL_CHOICE.md`; 7-8 seeds, no leakage).
   The Random Forest is deployed as a fixed choice (`ml/train.py --supervised`, default `rf_calibrated`; `auto` restores the
   old validation rule, which picked the better model in only 4 of 8 seeds). A validation-weighted average ties with it and
   was not adopted.
8. **User store:** `save()` replaces the whole table, so two concurrent writers can lose each other's new accounts; old rows
   can be replayed by someone with file access. Tampering with a row, emptying the table, or dropping a crafted `users.json`
   is detected. The model-signing key (`config/.model_key`) sits next to the models: anyone who can read it can re-sign.
9. **`@tanstack/react-start` is pinned to 1.168.60**, the first release without the known advisories. Newer releases
   (1.170.x) do not build with the current Vite configuration; revisit when upgrading.
10. **Some tests read local training output** (`tests/test_tiers.py` needs `data/features_sim.csv.gz` from
    `ml/simulate_events.py` and `ml/train.py`; CI creates it first).
11. **Your admin account** uses the default password until the `/setup` flow is completed with the one-time code printed at
    start-up.
12. **One test failed once and could not be reproduced** (`test_admin_login_needs_the_authenticator_and_leaks_no_code`, about 100
    reruns). Its assertions were made precise (no valid code in the response or console); the cause is unconfirmed.

## Done

### Security and robustness
- Removed the unauthenticated Telegram routes; plaintext passwords cannot log in; one-time setup code for first-run setup.
- The second login step is valid only right after the password step, for an approved account, with one answer for unknown
  users; rejecting an account revokes its sessions. A backup code cannot be redeemed twice under concurrency.
- Users are in signed SQLite rows (`security/user_store.py`); request limits and failed-login counts are in SQLite and survive
  restarts (`security/rate_limit_store.py`).
- Models and caches load only if they match a signed manifest, and a failed check now stops the scorer instead of falling
  back to a heuristic (`ml/model_integrity.py`).
- The public ngrok tunnel is opt-in (`SENTIHEALTH_NGROK=1`); behind it one proxy hop is trusted. The container runs
  `api/wsgi.py`, which issues the setup code and starts the watchers (before, `gunicorn dashboard:app` skipped both).
- Forwarded addresses in the OpenEMR adapter must be real IPs; a missing Docker no longer stalls polling.
- Dependencies pinned (`PyMySQL` added to the lock), frontend vulnerabilities 31 to 0, CI audits fail the build, CI and the
  frontend image use `npm ci`.
- `api/dashboard.py` split (1,614 to about 650 lines) into `routes_auth.py`, `routes_events.py`, `routes_incidents.py` and
  `auth_helpers.py`; 91 frontend tests; backend tests run against temporary data folders, not the real ones.

### Detection
- **Scoring bug fixed** in `ml/scoring_matrix.py`: the 0.01 clip in the context modifier raised a tier for every event with a
  user context (34-39 % of legitimate sessions reached High). Found by the black-box attacker study.
- **Simulator made realistic** (re-logins, per-workstation CPU) and models retrained; the simulated test set is harder
  (XGBoost macro-F1 0.974 to 0.879 before the model-choice study showed the seed-0 gap was an artefact).
- **Range guard** and **sustained unsupervised flags** (`models/decision_policy.json`): on OpenEMR 0 of 12 staff are flagged
  and 9 of 10 attack identities reach High (`evaluation/OPENEMR.md` keeps five versions of the same recorded traffic). In
  simulation the single Isolation-Forest flag put 44 % of legitimate sessions at Medium; sustained flags bring that to about
  23 % with no added High (`evaluation/UNSUPERVISED_LAYER.md`; picked from a small grid on the simulator test set, so somewhat
  optimistic).
- `ml/train.py` no longer crashes when the validation period lacks a tier (it falls back to uncalibrated probabilities and
  says so).

### Deception gate
- Score fix (`evaluation/GATE_SCORE_FIX.md`): the gate is fitted on a tie-broken score (score + 0.01 x Isolation-Forest
  anomaly) with a pooled fallback for small roles. In simulation the bound holds at alpha 1 % and 5 %, the full-decoy level can
  fire (0 % to 31-43 % of attack sessions at alpha 1 %), and no legitimate session sits in a role with the gate off. The
  gate now spends its full alpha (4.7 % of legitimate sessions at alpha 5 %, against 1.4 % when ties wasted the budget).
  `scripts/calibrate_deception.py` applies it by default, keeps High-tier sessions in the calibration set (excluding them
  pushed the realised rate above alpha; `--exclude-high` restores the old behaviour) and applies the 0.7 margin
  (`--margin 1.0` turns it off). `core/live_sentinel.py` now logs `anomaly_score`.
- The per-role guarantee holds from about 99 legitimate sessions per role (`evaluation/GATE_SCALING.md`).

### Dashboard
- **Models & Research -> "Model & evidence" panel** (`frontend/src/components/dashboard/EvidencePanel.tsx`, served by
  `api/routes_evidence.py` from `models/decision_policy.json`, `models/deception_gate.json` and `evaluation/evidence_index.json`):
  what each tier does, the sustained-flag and range-guard settings in force, deception-gate calibration progress, the OpenEMR
  result across its five versions with the caveat, and a reader for every study report. Only reports named in the index can be
  read through the endpoint. Edit `evaluation/evidence_index.json` when a report changes.

### Studies added (new reports in `evaluation/`)
- `BASELINES.md`: XGBoost is not significantly better than Isolation Forest or Mahalanobis on AUROC; it wins at a strict
  0.1 % false-alarm rate (91 % recall against 80-86 %); the unsupervised detectors catch the held-out attack family 100 % of
  the time against 76 %; dropping the volume/export features hurts most.
- `GATE_SCALING.md`, `GATE_RECALIBRATION.md`, `GATE_SCORE_FIX.md`, `BLACKBOX_ATTACKER.md` (with the earlier, wrong 6-9 %
  version kept as `BLACKBOX_ATTACKER_before_fixes.md`), `RF_VS_XGB.md`, `MODEL_CHOICE.md`, `UNSUPERVISED_LAYER.md`,
  `OPENEMR.md`.
