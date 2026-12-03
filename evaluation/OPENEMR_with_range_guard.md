# Detection on OpenEMR traffic (2026-12-02)

The sentinel scored the audit log of a real OpenEMR 7.0.3 (its login, access groups and audit log) through the same code path as the live sentinel (`core/openemr_adapter.py` -> `ml/scoring_matrix.py`). **The people are scripted and the 80 patients are invented**: this shows that the pipeline works against a real EHR and how models trained on simulated activity carry over to it. It is not a measurement on a hospital.

Run: 60 minutes of warm-up (staff log in at the start) + 20 minutes of evaluation with the attacks, 27,602 OpenEMR log rows -> 1,429 sentinel events. Legitimate pace (an assumption): a chart opened every 60-150 s (physicians), 75-200 s (clinicians), 150-240 s (front office). Staff connect from 10.20.x.x, attackers from outside addresses (one stolen login from an inside address).

> **Four versions of the same recorded traffic.** (1) `OPENEMR_before_retrain.md`: original models; staff reached High on 1.2 %-94 % of events. (2) `OPENEMR_retrained_with_tier_bug.md`: retrained, but a scoring bug raised a tier for every event with a user context. (3) `OPENEMR_retrained_bug_fixed.md`: bug fixed; no staff flagged, all 10 attacks at least Medium, only brute force High. (4) **This file:** plus a range guard (an event whose 5-minute or 1-hour chart reads or export volume exceeds 3 times the 99.9th percentile of NORMAL training rows is High; the limit is not tuned on this traffic). **Legitimate staff: 0 of 12 ever reach Medium or High. Attacks: 10 of 10 reach at least Medium; 3 of 10 reach High** (brute force, and the two fast stolen logins, 83 s and 136 s after they start). Credential stuffing (10 wrong passwords per account) stays Medium by design of the failed-login rule, and the slow stolen login (4 charts a minute, under the volume limit) stays Medium: that one is a real limit. Medium means restrict and alert an analyst; High means throttle and wait for a human.

## A. Audit-log signals only (CPU set to a neutral 0.3)

OpenEMR's audit log has no CPU figure, so here the CPU feature carries no information. This is what the sentinel can see from the log alone.

- **Legitimate staff, steady state (after the warm-up hour):** 12 accounts, 242 events. Scored Medium or High: **0** (0.0 %), High: **0** (0.0 %). Accounts that ever reached Medium+: **0 of 12**; High: **0 of 12**.
- **Legitimate staff, warm-up (the first hour after their logins):** 12 accounts, 688 events. Scored Medium or High: **0** (0.0 %), High: **0** (0.0 %). Accounts that ever reached Medium+: **0 of 12**; High: **0 of 12**.
- **Attack identities:** 10. Reached Medium or High: **10 of 10**; reached High: **3 of 10**.

| Identity | Scenario | Events | Peak tier | Peak score | First Medium after | First High after | Wrong passwords | Charts opened |
|---|---|---|---|---|---|---|---|---|
| admin | brute_force | 80 | High | 0.775 | 0 s | 18 s | 80 | 0 |
| doctor | cred_stuffing | 10 | Medium | 0.544 | 0 s | never | 10 | 0 |
| jsmith | cred_stuffing | 10 | Medium | 0.544 | 0 s | never | 10 | 0 |
| mjones | cred_stuffing | 10 | Medium | 0.544 | 0 s | never | 10 | 0 |
| nurse01 | cred_stuffing | 10 | Medium | 0.544 | 0 s | never | 10 | 0 |
| root | cred_stuffing | 10 | Medium | 0.544 | 0 s | never | 10 | 0 |
| sysadmin | cred_stuffing | 10 | Medium | 0.544 | 0 s | never | 10 | 0 |
| dr.cohen | stolen_bulk | 123 | High | 0.762 | 0 s | 136 s | 0 | 60 |
| desk.ahmed | stolen_fast | 153 | High | 0.762 | 0 s | 83 s | 0 | 75 |
| nurse.berg | stolen_stealth | 83 | Medium | 0.463 | 204 s | never | 0 | 40 |

Staff, steady state:

| Staff account | Group | Events | Peak tier | Peak score | Events Medium+ | Events High | Charts opened |
|---|---|---|---|---|---|---|---|
| desk.kim | Front Office | 14 | Low | 0.014 | 0 | 0 | 7 |
| desk.patel | Front Office | 14 | Low | 0.014 | 0 | 0 | 7 |
| desk.rossi | Front Office | 14 | Low | 0.014 | 0 | 0 | 7 |
| dr.lindqvist | Physicians | 24 | Low | 0.014 | 0 | 0 | 12 |
| dr.meyer | Physicians | 26 | Low | 0.014 | 0 | 0 | 13 |
| dr.okafor | Physicians | 24 | Low | 0.014 | 0 | 0 | 12 |
| dr.rao | Physicians | 26 | Low | 0.014 | 0 | 0 | 13 |
| dr.tanaka | Physicians | 28 | Low | 0.014 | 0 | 0 | 14 |
| nurse.brooks | Clinicians | 18 | Low | 0.014 | 0 | 0 | 9 |
| nurse.haddad | Clinicians | 18 | Low | 0.014 | 0 | 0 | 9 |
| nurse.novak | Clinicians | 18 | Low | 0.014 | 0 | 0 | 9 |
| nurse.silva | Clinicians | 18 | Low | 0.014 | 0 | 0 | 9 |

## B. With the EHR container's measured CPU

CPU read from `docker stats` every 5 s. A lab container idles near 0, far below the ~0.3 the models saw as normal in training, so this shows the cost of a feed that does not look like the training data.

- **Legitimate staff, steady state (after the warm-up hour):** 12 accounts, 242 events. Scored Medium or High: **0** (0.0 %), High: **0** (0.0 %). Accounts that ever reached Medium+: **0 of 12**; High: **0 of 12**.
- **Legitimate staff, warm-up (the first hour after their logins):** 12 accounts, 688 events. Scored Medium or High: **0** (0.0 %), High: **0** (0.0 %). Accounts that ever reached Medium+: **0 of 12**; High: **0 of 12**.
- **Attack identities:** 10. Reached Medium or High: **10 of 10**; reached High: **3 of 10**.

| Identity | Scenario | Events | Peak tier | Peak score | First Medium after | First High after | Wrong passwords | Charts opened |
|---|---|---|---|---|---|---|---|---|
| admin | brute_force | 80 | High | 0.765 | 0 s | 18 s | 80 | 0 |
| doctor | cred_stuffing | 10 | Medium | 0.497 | 0 s | never | 10 | 0 |
| jsmith | cred_stuffing | 10 | Medium | 0.497 | 0 s | never | 10 | 0 |
| mjones | cred_stuffing | 10 | Medium | 0.497 | 0 s | never | 10 | 0 |
| nurse01 | cred_stuffing | 10 | Medium | 0.497 | 0 s | never | 10 | 0 |
| root | cred_stuffing | 10 | Medium | 0.497 | 0 s | never | 10 | 0 |
| sysadmin | cred_stuffing | 10 | Medium | 0.508 | 0 s | never | 10 | 0 |
| dr.cohen | stolen_bulk | 123 | High | 0.762 | 0 s | 136 s | 0 | 60 |
| desk.ahmed | stolen_fast | 153 | High | 0.762 | 0 s | 83 s | 0 | 75 |
| nurse.berg | stolen_stealth | 83 | Medium | 0.463 | 142 s | never | 0 | 40 |

Staff, steady state:

| Staff account | Group | Events | Peak tier | Peak score | Events Medium+ | Events High | Charts opened |
|---|---|---|---|---|---|---|---|
| desk.kim | Front Office | 14 | Low | 0.014 | 0 | 0 | 7 |
| desk.patel | Front Office | 14 | Low | 0.014 | 0 | 0 | 7 |
| desk.rossi | Front Office | 14 | Low | 0.014 | 0 | 0 | 7 |
| dr.lindqvist | Physicians | 24 | Low | 0.014 | 0 | 0 | 12 |
| dr.meyer | Physicians | 26 | Low | 0.014 | 0 | 0 | 13 |
| dr.okafor | Physicians | 24 | Low | 0.014 | 0 | 0 | 12 |
| dr.rao | Physicians | 26 | Low | 0.014 | 0 | 0 | 13 |
| dr.tanaka | Physicians | 28 | Low | 0.014 | 0 | 0 | 14 |
| nurse.brooks | Clinicians | 18 | Low | 0.014 | 0 | 0 | 9 |
| nurse.haddad | Clinicians | 18 | Low | 0.014 | 0 | 0 | 9 |
| nurse.novak | Clinicians | 18 | Low | 0.014 | 0 | 0 | 9 |
| nurse.silva | Clinicians | 18 | Low | 0.014 | 0 | 0 | 9 |

## How to read this

- Misses and false alarms are shown, not hidden. The attacks differ in how loud they are; the slow stolen login from an inside address is the hardest.
- Differences between A and B come from one feature (CPU), which shows how much the models depend on telemetry the EHR's own log does not provide.
- 12 legitimate accounts is far too few to calibrate the per-role deception gate (about 100 sessions per role are needed for alpha = 1 %), so the gate stays off here by design; its guarantee is evaluated on CERT r4.2 (`evaluation/CERT_SESSIONS.md`).
- Pace, addresses and attack shapes are choices made in `ml/experiments/openemr_eval.py`; a real hospital's rhythm would differ.

Reproduce: `cd deploy/openemr && docker compose up -d`, `python3 deploy/openemr/seed_openemr.py`, then `python3 ml/experiments/openemr_eval.py --minutes 20 --warmup 60 --out evaluation/OPENEMR.md`.
