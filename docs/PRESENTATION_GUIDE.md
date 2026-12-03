# SentiHealth: presentation guide (from zero to a live demo)

Read this once through, then use the parts you need. Everything here is taken from the project's own files and measured
results; where something is a limitation it says so, and you should say so too. An evaluator trusts a presenter who names
the weak points before being asked.

**Contents**
1. The 60-second version
2. The problem
3. The idea in three parts
4. How the system works, step by step
5. What the tiers do, and the deception gate in plain words
6. How the system protects itself
7. Results: the numbers, and how to say them honestly
8. The live demo: set-up checklist and a 10-minute script
9. Questions you may be asked, with answers
10. Limitations: say these first
11. Glossary
12. One-page cheat sheet

---

## 1. The 60-second version

> Hospitals hold sensitive patient records, and most attacks on them look like ordinary staff activity: a stolen login that
> opens charts, a slow download, a password-guessing run. SentiHealth watches how every user and address behaves, scores it
> as Low, Medium or High risk, and responds in steps: log it, alert an analyst, or throttle and ask a human to approve a
> block. Its main research idea is **safe deception**: when it is confident an attacker is inside, it can serve fake
> patient records (decoys) instead of real ones, and it uses a statistical method, conformal prediction, to put a
> **bound on how often a legitimate clinician is ever shown decoy data by mistake**. We tested the detection on simulated
> hospital activity and on a real open-source EHR (OpenEMR) with scripted users, and the deception bound on a public
> insider-threat benchmark (CERT r4.2). It has not been tested on a real hospital's data, and I will show you exactly what
> that means.

## 2. The problem

- Patient data is valuable and the law (HIPAA, GDPR) makes a leak expensive.
- Hospital staff legitimately open many records, at odd hours, in emergencies. Simple rules ("more than N records") either
  miss attacks or drown analysts in false alarms.
- A **false alarm that blocks a clinician can hurt a patient**. Serving **fake data to a clinician by mistake** is worse.
  So any automatic defence needs a way to keep its mistakes bounded.
- There is no public dataset of hospital EHR access logs with labelled attacks, which is why the project uses a simulator,
  a public benchmark for the deception bound, and a real EHR with scripted users.

## 3. The idea in three parts

1. **Detect** with several signals together: a supervised model (Random Forest, calibrated), an unsupervised model
   (Isolation Forest: "this is unlike this user's normal"), simple rules (many failed logins), a volume guard ("far more
   than any normal user did"), and clinical context (on shift, badge entry, emergency).
2. **Respond in tiers** with a human in the loop for the serious cases, and every action written to a tamper-evident
   (hash-chained) audit log. By default responses run in **dry-run mode**: they show what they would do without really
   blocking anything.
3. **Deceive safely**: serve decoy records to a flagged attacker, but only through a **per-role conformal gate** that bounds
   how often a legitimate session can be deceived. If the gate has too little data, it stays **off** (fail-safe): nobody is
   deceived.

## 4. How the system works, step by step

```
EHR (web app or OpenEMR)  ->  events  ->  live sentinel  ->  tier  ->  response  ->  audit log  ->  dashboard
                                              |                           \-> deception gate -> decoys
                                              +-> features, models, rules, context
```

1. **The EHR** produces events: logins, failed logins, chart opens, exports. The demo EHR is a small Node.js web app
   (`webapp/`). The real-EHR option reads OpenEMR's own audit log through an adapter (`core/openemr_adapter.py`).
2. **The live sentinel** (`core/live_sentinel.py`) reads events as they arrive and builds **29 features per user-and-address
   pair** over 5-minute, 1-hour and 24-hour windows (logins, failures, chart reads, export volume, requests, distinct
   endpoints, CPU, time of day, off-shift score, IP reputation, ratios to that user's own 24-hour baseline).
3. **Scoring** (`ml/scoring_matrix.py`):
   - the calibrated Random Forest gives probabilities for Low / Medium / High, turned into a tier with a cost-based rule
     (missing an attack costs more than a false alarm);
   - rules: 4 to 15 failed logins is at least Medium, more than 15 is High;
   - the **range guard**: activity more than 3 times the highest normal level seen in training goes straight to High
     (tree models cannot extrapolate beyond what they saw);
   - the **sustained unsupervised flag**: the Isolation Forest flags an event as unusual; **3 flags from the same user and
     address within 15 minutes** give Medium, **5 flags plus support from the supervised model or a rule** give High (one
     stray flag is noise);
   - **clinical context** (on shift with badge entry, emergency, registered proxy) can lower a tier, and an off-roster
     external login raises it.
4. **Response** (`core/self_healing_responder.py`): Low is logged; Medium restricts and alerts an analyst; High throttles and
   asks an administrator (with MFA) to approve a block. If nobody answers within **90 seconds** the system contains the
   threat automatically (blocks the address, takes a snapshot) and puts it in the **Stasis review queue** for later review.
5. **The audit log** is a hash chain: each entry contains the hash of the previous one, so changing history is detectable
   (the dashboard shows "Ledger intact, all blocks verified").
6. **The dashboard** (`api/` Flask backend, `frontend/` React) shows incidents, lets an admin approve or deny, shows the
   deception safety status, model health, and the new **Model & evidence** panel.

## 5. What the tiers do, and the deception gate in plain words

| Tier | Meaning | Action |
|---|---|---|
| Low | normal for this user and address | log only |
| Medium | unusual, or a rule fired | restrict and alert an analyst |
| High | the model, a rule, the range guard or sustained flags say attack | throttle and wait for a human; the gate may serve decoys |

**The deception gate in plain words.** Collect the highest risk score of many sessions that we know were legitimate. Pick
a threshold so that only 1 % of those sessions ever went above it (that 1 % is called alpha). Do this separately for each
staff role (nurse, doctor, billing...), because roles behave differently. Then a new legitimate session is above the
threshold with probability at most alpha, **provided future legitimate sessions look like the calibration ones**
(exchangeability). The bound is on the whole session, so deciding at every event does not add up the risk.

Two practical facts to state yourself:
- The gate needs about **99 legitimate sessions per role** for alpha = 1 %. With fewer it switches itself **off**. On this
  installation it is off now ("34 of about 99 sessions"), which is the safe state.
- It holds only if behaviour stays comparable to the calibration period; we measured where it slips (weekends and
  off-hours) and added a safety margin of 0.7 (`evaluation/GATE_RECALIBRATION.md`).

## 6. How the system protects itself

- **Passwords** are stored with PBKDF2; plaintext passwords cannot log in.
- **Multi-factor login for every user**: password, then a 6-digit authenticator code (TOTP) or one of 8 single-use backup
  codes. The second step is only valid right after the password step. Admin enrolment shows a QR once.
- **First-run setup** needs a one-time code printed in the server console, so nobody else can claim the admin account.
- **Sessions** are stored hashed with an idle timeout; **lockouts** after 5 failed attempts in 15 minutes; **rate limits**
  persist in a database.
- **Signed data**: users are signed rows in SQLite (tampering is detected); models and caches load only if they match a
  signed manifest, and a failed check stops the scorer.
- **Privacy**: addresses are pseudonymised on screen until an admin reveals one (the reveal is logged); crypto-shredding for
  deleted data.
- **Dependencies**: `npm audit` reports 0 vulnerabilities (it was 31); CI fails the build on high-severity advisories.
- **Tests**: 123 backend and 109 frontend tests pass.

## 7. Results: the numbers, and how to say them honestly

**Say first:** "All detection numbers are on simulated data written by the same author as the features, except where I say
otherwise. They show the method works; they are not a claim about a real hospital."

| What | Result | How to say it |
|---|---|---|
| Detection on the simulator (8 seeds) | Random Forest macro-F1 0.974, XGBoost 0.958; no reliable difference | "The two supervised models are equivalent on this data; I deploy the Random Forest as a fixed choice." |
| Baselines (`BASELINES.md`) | XGBoost vs Isolation Forest and Mahalanobis: AUROC about 0.996 for all; at a strict 0.1 % false-alarm rate XGBoost catches 91 % against 80 to 86 % | "A supervised model is not magic; it wins at strict false-alarm rates." |
| Unseen attack family | the unsupervised detectors catch it 100 % of the time, XGBoost 76 % | "That is why an unsupervised layer sits next to the supervised one." |
| Real EHR, scripted users (`OPENEMR.md`) | OpenEMR 7.0.3, 12 staff, 10 attack identities: **0 of 12 staff flagged; 9 of 10 attack identities reach High** (brute force in 4 s, credential stuffing about 80 s, fast stolen logins 83 to 136 s); the slow stolen login only reaches Medium | "Real EHR software, scripted people, invented patients: not hospital data." |
| How it got there | the same recorded traffic scored five times: first models flagged staff on 1.2 to 94 % of events; a simulator fix, a scoring bug fix, a range guard and sustained flags brought that to 0 | "I kept all five versions so you can see what each change did." |
| Deception bound on CERT r4.2 (public benchmark, 4.13 M events, 1.44 M sessions) | at alpha = 1 %: **1.01 % of legitimate sessions deceived, 0 of 145 roles significantly above alpha**, against 5 of 145 for one shared threshold | "The per-role part matters: one shared threshold breaks for some roles." |
| Where the bound slips | with time-ordered calibration, weekend and off-hours sessions go above alpha; role x day-type groups and a 0.7 margin fix it in simulation | "I measured the failure and fixed it, but only the margin is live." |
| Sustained unsupervised flags (simulation) | legitimate sessions reaching Medium fall from 44 % to about 23 %; attack rows at High rise from 23 % to 74 % | "I picked this from a small grid on the simulator, so it is somewhat optimistic." |
| Black-box attacker | with up to 2,000 queries and only an alarm/no-alarm answer, an attacker keeps about 13 to 30 % of a loud attack's yield undetected and is still caught in 37 to 73 % of re-runs | "A lower bound: my attacker is simple." |

## 8. The live demo

### 8.1 Do this the evening before (30 minutes, once)

1. Close anything on ports 5001 and 8000. Find leftovers with `lsof -nP -iTCP:5001 -sTCP:LISTEN` and stop them.
2. Start the four parts, each in its own Terminal window, **from `/Users/riyaaggarwal/Projects/SentiHealth`** (the working
   folder, which has the models, data and your accounts):

   ```bash
   source .venv/bin/activate && python3 api/dashboard.py            # window 1: backend on :5001
   ```
   ```bash
   cd webapp && node app.js                                         # window 2: the demo EHR on :3000
   ```
   ```bash
   source .venv/bin/activate && SENTIHEALTH_TEST_MODE=1 python3 core/live_sentinel.py   # window 3: the sentinel (test mode)
   ```
   ```bash
   cd frontend && npm run dev                                       # window 4: the website on :8000
   ```
3. Open `http://localhost:8000`, sign in as admin (password, then the 6-digit code from your authenticator app, or a backup
   code). Keep your backup codes somewhere safe and **not in chat**.
4. Rehearse the whole script below once. Note anything that does not work; I have not re-run the complete live demo with
   all four windows tonight, so this rehearsal is how you find out.
5. Leave dry-run mode on (`SENTIHEALTH_DRY_RUN=1` is the default): nothing will really be blocked on your machine.
6. Do not start the public tunnel (`SENTIHEALTH_NGROK`) for the demo; it is off by default.
7. Plug in the laptop, turn off notifications, set the browser zoom so the text is readable, keep this guide open.

### 8.2 The 10-minute script

| Min | Where | What to do | What to say |
|---|---|---|---|
| 0:00 | slides or this guide | the 60-second version (section 1) | "Detect, respond in steps, deceive safely with a bound." |
| 1:00 | login page | sign in with password and authenticator code | "Every user, admin included, has multi-factor login. No code is ever shown by the server." |
| 2:00 | **Operations** page | point at the stats, the **Ledger intact** badge, the **Deception safety** card, the triage queue | "This is the analyst's view. The ledger is a hash chain: changing history breaks it. The safety card says deception is **off** because the gate has 34 of about 99 sessions it needs: that is the fail-safe." |
| 3:00 | **Admin console** -> *Model & response health* -> **Tabletop exercise** | click **Run full demo** (it runs brute force, port scan, DDoS and exfiltration in order, with progress) | "These are bundled attack simulators against the demo EHR. The sentinel scores the events live." |
| 4:30 | back to **Operations** | watch incidents appear; open one; show the tier, the score and the explanation text | "Each incident explains itself: the indicators and the recommended action." |
| 5:30 | triage queue | click **Approve** or **Deny** within 90 seconds on a High incident | "A human approves the block, with a time limit. If nobody answers in 90 seconds the system contains it and puts it in the Stasis queue." (An old incident shows "no pending authorization": that is the same timeout.) |
| 6:30 | **Models & Research** -> **Model & evidence** | scroll through: tiers, sustained flags, range guard, gate progress bar, the OpenEMR table | "Here are the rules in force and what was measured. The OpenEMR table is the same recorded traffic scored five times." |
| 7:30 | same panel | click **Read** on version 5 (or **Read report** on Baselines) | "Every claim links to the report behind it, with its caveats." |
| 8:30 | same page, lower | the **Research: safety-bounded deception** table | "On the public CERT benchmark the per-role gate keeps legitimate sessions at 1.01 % at alpha 1 %, with no role above alpha." |
| 9:15 | **Admin console** | *Accounts*: approve or reset an authenticator (shows a QR once) | "Account lifecycle: approval creates the authenticator; the QR and backup codes are shown once." |
| 9:45 | | state the three limitations (section 10) | "Simulated data, scripted staff, and the live gate needs data to switch on." |

### 8.3 If something goes wrong

- **Blank dashboard or "API unreachable":** window 1 is not running or is on another port: restart it, refresh with
  `Cmd+Shift+R`.
- **Tabletop buttons do nothing or no incidents appear:** the sentinel must run with `SENTIHEALTH_TEST_MODE=1` (window 3)
  and the demo EHR must be up (window 2). Otherwise skip to the evidence panel and say the live feed is in the recording or
  screenshots.
- **"No pending authorization for this IP":** the 90-second window already closed; start a new simulation and answer sooner.
- **Locked out after wrong codes:** 5 failures in 15 minutes lock the account for 15 minutes. Wait, or use a different
  admin approach; do not try codes repeatedly.
- **Login page shows a demo option when the server is unreachable:** it opens a sample-data demo mode. Say clearly that it
  is sample data.
- **Plan B:** have screenshots of the Operations page, the evidence panel and one incident ready.

## 9. Questions you may be asked, with answers

1. **Is this validated on real hospital data?** No. The simulator is written by the same author as the features. A real
   EHR (OpenEMR) was used with scripted staff and invented patients, and the deception bound was tested on a public
   benchmark (CERT r4.2, itself synthetic). The next step is a pilot with real or de-identified logs.
2. **Why trust numbers from your own simulator?** You should not rely on them for real-world performance. They show the
   method works and let us compare methods under the same conditions. That is why the OpenEMR run and the public benchmark
   exist, and why the limitations are stated up front.
3. **What is conformal prediction?** A way to pick a threshold from known-legitimate examples so that a new legitimate
   example exceeds it with probability at most alpha, with no assumption about the shape of the data, only that the new
   example resembles the calibration ones (exchangeability).
4. **What if staff behaviour changes?** The bound can be exceeded until the gate is recalibrated. We measured it: weekends
   and off-hours need their own calibration; under a 1.8 times read-rate drift a stale calibration gave 2.1 % to 6.9 % at
   alpha 1 %, and recalibrating on the last 7 days brought it back to 0.9 %.
5. **Why not just block suspicious users?** A false block can delay care. Medium alerts a person; High asks a person; the
   deception gate has a stated error bound. Responses run in dry-run mode unless switched on.
6. **Isn't serving fake records dangerous for a clinician?** Yes, which is why the gate exists and fails safe (off) with
   too little data, why sessions on the clinical network and allow-listed clinician accounts are never deceived, and why the
   dashboard shows the live count of deceived sessions.
7. **Random Forest or XGBoost?** No reliable difference over 8 seeds. We deploy the Random Forest as a fixed choice because
   picking by one validation split changed the winner with the random seed.
8. **Your first OpenEMR result flagged all staff. What happened?** The simulator had staff log in once a day, so any recent
   login looked unusual to the models. We made the simulator realistic, found and fixed a scoring bug (a tier was raised for
   every event with a user context), added a range guard and sustained unsupervised flags, and kept all five versions of the
   measurement.
9. **Did you tune on the evaluation traffic?** Partly, and we say so. The sustained-flag settings were picked on the
   simulator test set and then applied unchanged to OpenEMR, but the design followed earlier looks at the same traffic.
   It is one run with 12 scripted staff.
10. **What attack still gets through?** A slow stolen login (about 4 charts a minute) reaches only Medium on OpenEMR. A
    black-box attacker that learns only "alarm or not" keeps about 13 to 30 % of a loud attack's yield, and is caught in
    37 to 73 % of re-runs. The attacker we modelled is simple.
11. **Why an Isolation Forest as well?** It does not need labelled attacks, so it catches unseen attack types: 100 % against
    76 % for the supervised model on the held-out family. Alone it causes too many Medium alerts, which is why flags must be
    sustained.
12. **Could an attacker tamper with the system?** Models and users are signed, the audit log is hash-chained, the second login
    step is bound to the password step, and the setup needs a one-time code. A single-node log can still be altered by
    someone with root on the host; that is stated as a limitation.
13. **How does it scale?** Features are per user-and-address windows computed as events stream in; scoring takes about 1 ms
    per event for the model. It has not been load-tested at hospital scale.
14. **What is novel here?** Not the detectors. The contribution is the per-role conformal gate for deception with a stated
    bound, tested where it fails (small roles, weekends, drift) and with an adaptive attacker. Related work is in
    `docs/related_work.md`.
15. **Why does the gate show "off"?** It needs about 99 legitimate sessions per role (about 142 with the safety margin) and
    has 34. Off is the safe state: nobody is deceived.
16. **What would you do next?** A pilot on de-identified real logs, retraining on a site's own data (the volume limits come
    from the simulator), wiring the full recalibration policy, and a stronger adaptive attacker.
17. **How was it built?** Answer plainly about what you did and which tools or assistants you used. If you are unsure of a
    detail, say so and point to the report; do not guess.

## 10. Limitations: say these first

- **No real hospital data.** Simulator, a real EHR with scripted staff and invented patients, and a synthetic public
  benchmark.
- **The live deception gate is off** until it has about 99 legitimate sessions per role; the live log has no roles yet.
- **Settings come from the simulator** (the volume guard, the sustained-flag counts): they must be re-derived on a
  site's own logs.
- **The OpenEMR result is one run** (12 staff, 242 steady-state staff events, 10 attack identities).
- **A slow stolen login only reaches Medium**; a black-box attacker keeps part of its yield.
- **The bound needs exchangeability** and slips with weekend and off-hours behaviour unless recalibrated.
- Full list: `docs/KNOWN_ISSUES.md`.

## 11. Glossary

- **EHR**: electronic health record system.
- **Tier**: Low, Medium or High risk of an event or session.
- **Features**: numbers computed from recent events (for example failed logins in the last 5 minutes).
- **Random Forest, XGBoost**: supervised models trained on labelled examples. **Isolation Forest**: unsupervised, scores how
  unusual something is.
- **Calibrated**: predicted probabilities match real frequencies.
- **Alpha**: the allowed share of legitimate sessions that may be deceived (1 % here).
- **Conformal prediction / exchangeability**: the threshold method and its one assumption (see question 3).
- **Mondrian (per-role) calibration**: a separate threshold for each role.
- **TOTP**: the 6-digit code from an authenticator app that changes every 30 seconds. **Backup code**: 8 digits, works once.
- **Stasis**: the review queue for threats the system contained automatically after 90 seconds without an answer.
- **Dry-run**: responses are shown but not carried out.
- **Hash chain**: each log entry includes the hash of the previous one, so edits are detectable.
- **Mirage**: the project's name for the decoy-serving component.
- **Range guard**: raises an event to High when volume is far above anything normal in training.

## 12. One-page cheat sheet

- **Ports:** website `localhost:8000`, backend `localhost:5001`, demo EHR `localhost:3000`.
- **Tiers:** Low log; Medium restrict and alert; High throttle and ask a human; 90 s then auto-contain.
- **Sustained flags:** Medium 3 flags in 15 min; High 5 flags plus support. **Range guard:** more than 3 times normal.
- **OpenEMR:** 0 of 12 staff flagged; 9 of 10 attacks High; slow stolen login stays Medium.
- **CERT r4.2 at alpha 1 %:** 1.01 % legitimate sessions deceived; 0 of 145 roles above alpha (shared threshold: 5 of 145).
- **Gate:** needs about 99 sessions per role; live status "34 of about 99", off (fail-safe).
- **Models:** Random Forest and XGBoost, no reliable difference (macro-F1 0.974 against 0.958); unsupervised catches the unseen
  family 100 % against 76 %.
- **Black-box attacker:** keeps 13 to 30 % of a loud attack's yield; caught in 37 to 73 % of re-runs.
- **Quality:** 123 backend and 109 frontend tests; 0 npm vulnerabilities (was 31).
- **First sentence of the limitations:** "No real hospital data."
- **Where the evidence is:** dashboard -> Models & Research -> Model & evidence, or the `evaluation/` folder.
