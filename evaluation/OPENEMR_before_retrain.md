# Detection on OpenEMR traffic (2026-12-02)

The sentinel scored the audit log of a real OpenEMR 7.0.3 (its login, access groups and audit log) through the same code path as the live sentinel (`core/openemr_adapter.py` -> `ml/scoring_matrix.py`). **The people are scripted and the 80 patients are invented**: this shows that the pipeline works against a real EHR and how models trained on simulated activity carry over to it. It is not a measurement on a hospital.

Run: 60 minutes of warm-up (staff log in at the start) + 20 minutes of evaluation with the attacks, 27,602 OpenEMR log rows -> 1,429 sentinel events. Legitimate pace (an assumption): a chart opened every 60-150 s (physicians), 75-200 s (clinicians), 150-240 s (front office). Staff connect from 10.20.x.x, attackers from outside addresses (one stolen login from an inside address).

## A. Audit-log signals only (CPU set to a neutral 0.3)

OpenEMR's audit log has no CPU figure, so here the CPU feature carries no information. This is what the sentinel can see from the log alone.

- **Legitimate staff, steady state (after the warm-up hour):** 12 accounts, 242 events. Scored Medium or High: **242** (100.0 %), High: **3** (1.2 %). Accounts that ever reached Medium+: **12 of 12**; High: **2 of 12**.
- **Legitimate staff, warm-up (the first hour after their logins):** 12 accounts, 688 events. Scored Medium or High: **688** (100.0 %), High: **91** (13.2 %). Accounts that ever reached Medium+: **12 of 12**; High: **12 of 12**.
- **Attack identities:** 10. Reached Medium or High: **10 of 10**; reached High: **10 of 10**.

| Identity | Scenario | Events | Peak tier | Peak score | First Medium after | First High after | Wrong passwords | Charts opened |
|---|---|---|---|---|---|---|---|---|
| admin | brute_force | 80 | High | 0.988 | 0 s | 0 s | 80 | 0 |
| doctor | cred_stuffing | 10 | High | 0.937 | 0 s | 0 s | 10 | 0 |
| jsmith | cred_stuffing | 10 | High | 0.937 | 0 s | 0 s | 10 | 0 |
| mjones | cred_stuffing | 10 | High | 0.937 | 0 s | 0 s | 10 | 0 |
| nurse01 | cred_stuffing | 10 | High | 0.937 | 0 s | 0 s | 10 | 0 |
| root | cred_stuffing | 10 | High | 0.937 | 0 s | 0 s | 10 | 0 |
| sysadmin | cred_stuffing | 10 | High | 0.937 | 0 s | 0 s | 10 | 0 |
| dr.cohen | stolen_bulk | 123 | High | 0.988 | 0 s | 0 s | 0 | 60 |
| desk.ahmed | stolen_fast | 153 | High | 0.988 | 0 s | 0 s | 0 | 75 |
| nurse.berg | stolen_stealth | 83 | High | 0.924 | 0 s | 0 s | 0 | 40 |

Staff, steady state:

| Staff account | Group | Events | Peak tier | Peak score | Events Medium+ | Events High | Charts opened |
|---|---|---|---|---|---|---|---|
| desk.kim | Front Office | 14 | Medium | 0.463 | 14 | 0 | 7 |
| desk.patel | Front Office | 14 | Medium | 0.463 | 14 | 0 | 7 |
| desk.rossi | Front Office | 14 | Medium | 0.463 | 14 | 0 | 7 |
| dr.lindqvist | Physicians | 24 | Medium | 0.463 | 24 | 0 | 12 |
| dr.meyer | Physicians | 26 | Medium | 0.463 | 26 | 0 | 13 |
| dr.okafor | Physicians | 24 | High | 0.762 | 24 | 2 | 12 |
| dr.rao | Physicians | 26 | Medium | 0.463 | 26 | 0 | 13 |
| dr.tanaka | Physicians | 28 | High | 0.762 | 28 | 1 | 14 |
| nurse.brooks | Clinicians | 18 | Medium | 0.463 | 18 | 0 | 9 |
| nurse.haddad | Clinicians | 18 | Medium | 0.463 | 18 | 0 | 9 |
| nurse.novak | Clinicians | 18 | Medium | 0.463 | 18 | 0 | 9 |
| nurse.silva | Clinicians | 18 | Medium | 0.463 | 18 | 0 | 9 |

## B. With the EHR container's measured CPU

CPU read from `docker stats` every 5 s. A lab container idles near 0, far below the ~0.3 the models saw as normal in training, so this shows the cost of a feed that does not look like the training data.

- **Legitimate staff, steady state (after the warm-up hour):** 12 accounts, 242 events. Scored Medium or High: **242** (100.0 %), High: **228** (94.2 %). Accounts that ever reached Medium+: **12 of 12**; High: **12 of 12**.
- **Legitimate staff, warm-up (the first hour after their logins):** 12 accounts, 688 events. Scored Medium or High: **688** (100.0 %), High: **664** (96.5 %). Accounts that ever reached Medium+: **12 of 12**; High: **12 of 12**.
- **Attack identities:** 10. Reached Medium or High: **10 of 10**; reached High: **10 of 10**.

| Identity | Scenario | Events | Peak tier | Peak score | First Medium after | First High after | Wrong passwords | Charts opened |
|---|---|---|---|---|---|---|---|---|
| admin | brute_force | 80 | High | 0.988 | 0 s | 0 s | 80 | 0 |
| doctor | cred_stuffing | 10 | High | 0.939 | 0 s | 0 s | 10 | 0 |
| jsmith | cred_stuffing | 10 | High | 0.939 | 0 s | 0 s | 10 | 0 |
| mjones | cred_stuffing | 10 | High | 0.939 | 0 s | 0 s | 10 | 0 |
| nurse01 | cred_stuffing | 10 | High | 0.939 | 0 s | 0 s | 10 | 0 |
| root | cred_stuffing | 10 | High | 0.939 | 0 s | 0 s | 10 | 0 |
| sysadmin | cred_stuffing | 10 | High | 0.939 | 0 s | 0 s | 10 | 0 |
| dr.cohen | stolen_bulk | 123 | High | 0.988 | 0 s | 0 s | 0 | 60 |
| desk.ahmed | stolen_fast | 153 | High | 0.969 | 0 s | 0 s | 0 | 75 |
| nurse.berg | stolen_stealth | 83 | High | 0.861 | 0 s | 0 s | 0 | 40 |

Staff, steady state:

| Staff account | Group | Events | Peak tier | Peak score | Events Medium+ | Events High | Charts opened |
|---|---|---|---|---|---|---|---|
| desk.kim | Front Office | 14 | High | 0.762 | 14 | 9 | 7 |
| desk.patel | Front Office | 14 | High | 0.762 | 14 | 10 | 7 |
| desk.rossi | Front Office | 14 | High | 0.762 | 14 | 9 | 7 |
| dr.lindqvist | Physicians | 24 | High | 0.762 | 24 | 24 | 12 |
| dr.meyer | Physicians | 26 | High | 0.762 | 26 | 26 | 13 |
| dr.okafor | Physicians | 24 | High | 0.762 | 24 | 24 | 12 |
| dr.rao | Physicians | 26 | High | 0.762 | 26 | 26 | 13 |
| dr.tanaka | Physicians | 28 | High | 0.762 | 28 | 28 | 14 |
| nurse.brooks | Clinicians | 18 | High | 0.762 | 18 | 18 | 9 |
| nurse.haddad | Clinicians | 18 | High | 0.762 | 18 | 18 | 9 |
| nurse.novak | Clinicians | 18 | High | 0.762 | 18 | 18 | 9 |
| nurse.silva | Clinicians | 18 | High | 0.762 | 18 | 18 | 9 |

## How to read this

- Misses and false alarms are shown, not hidden. The attacks differ in how loud they are; the slow stolen login from an inside address is the hardest.
- Differences between A and B come from one feature (CPU), which shows how much the models depend on telemetry the EHR's own log does not provide.
- 12 legitimate accounts is far too few to calibrate the per-role deception gate (about 100 sessions per role are needed for alpha = 1 %), so the gate stays off here by design; its guarantee is evaluated on CERT r4.2 (`evaluation/CERT_SESSIONS.md`).
- Pace, addresses and attack shapes are choices made in `ml/experiments/openemr_eval.py`; a real hospital's rhythm would differ.

Reproduce: `cd deploy/openemr && docker compose up -d`, `python3 deploy/openemr/seed_openemr.py`, then `python3 ml/experiments/openemr_eval.py --minutes 20 --warmup 60 --out evaluation/OPENEMR.md`.
