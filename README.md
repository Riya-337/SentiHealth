# SentiHealth

**Intrusion detection and response for hospital information systems, with a bound on how often legitimate staff are served decoy data, proven under exchangeability and tested where it fails.**

[![ci](https://github.com/Riya-337/SentiHealth/actions/workflows/ci.yml/badge.svg)](https://github.com/Riya-337/SentiHealth/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.12%2B-blue?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)

**[▶ Live demo](https://unisyshealth.vercel.app/)**: on the sign-in page, click **Open demo instead** to explore the dashboard
with simulated data, no account needed. (Free hosting: the first visit after a quiet spell can take a moment to load.)

SentiHealth watches activity on a hospital EHR (electronic health record) server, scores every user and IP with calibrated machine-learning models, and responds in proportion to the risk: logging, throttling, account locks, or blocking after an administrator approves with MFA. Every action goes into a tamper-evident audit log.

Its research contribution is **safety-bounded deception**. Serving fake patient records to an attacker is a strong defence, but serving them to a clinician by mistake can harm a patient. SentiHealth decides when to deceive with a per-role conformal gate that bounds, for every staff role with enough calibration sessions (about 99 for α = 1 %; with fewer the gate switches itself off for that role), the probability that a legitimate session is deceived by α (for example 1 %), as long as each role's behaviour stays comparable to its calibration period. Measured with time-ordered calibration the bound is slightly exceeded for sessions outside the calibration mix (weekends, off-hours); [`evaluation/GATE_RECALIBRATION.md`](evaluation/GATE_RECALIBRATION.md) shows why and the fix (role x day-type groups and a 0.7 margin). The experiments test that condition, including where it fails.

> Built by [Riya Aggarwal](https://github.com/Riya-337), RV College of Engineering, Bengaluru · Unisys Innovation Program 2026: Top 50 nationally.

## At a glance

| | |
|---|---|
| **Problem** | Decoy records stop attackers, but a decoy shown to a clinician can harm a patient. How often may that happen? |
| **Idea** | A per-role conformal gate: deceive a session only when its risk exceeds a threshold calibrated on that role's legitimate sessions, with a proven bound α on legitimate sessions deceived. |
| **Public benchmark** | CERT r4.2, 1.44 M sessions, 5 seeds, α = 1 %: **0 of 145 roles** significantly above α with the per-role gate, versus 5 / 145 with one shared threshold (worst role 13.4 %). |
| **Real EHR test** | OpenEMR 7.0.3, 80-minute scripted run (27,602 audit-log rows): **0 of 12 staff flagged**, 10 of 10 attack identities flagged, 9 at High. |
| **Honest negatives** | Identifier leakage in WUSTL-EHMS-2020 (F1 1.00 → 0.71 without it), bound exceeded under drift until recalibration, slow attacks evade cheaply. All reported below. |
| **Engineering** | Live sentinel, tiered response with MFA approval, hash-chained audit log, signed models, 123 backend tests and 109 frontend tests in CI. |

**Stack:** Python · XGBoost · Random Forest · Isolation Forest · scikit-learn · SHAP · conformal prediction · Flask · React + TypeScript dashboard · SQLite · Docker · OpenEMR / FHIR · GitHub Actions

---

## Contents

1. [Research: safety-bounded deception](#research-safety-bounded-deception)
2. [How it works](#how-it-works)
3. [Detection models](#detection-models)
4. [Quickstart](#quickstart)
5. [Reproducing the experiments](#reproducing-the-experiments)
6. [Repository layout](#repository-layout)
7. [Limitations](#limitations)

---

## Research: safety-bounded deception

**Method.** A session is one user's or IP's activity without a gap longer than 30 minutes. The session is deceived from the first moment its running maximum risk score exceeds a threshold τ. τ is set by split conformal prediction on the whole-session maxima of known-legitimate sessions, separately for each staff role (Mondrian calibration). If future legitimate sessions resemble the calibration sessions, then for every role

```
P(a legitimate session is ever deceived) ≤ α
```

The bound covers the whole session, so the repeated per-event decisions do not add up. Mislabelled attacks in the calibration set can loosen it, but by at most a factor of 1 + m/(n+1) for m mislabelled among n sessions. Statements and proofs: [`docs/theory.md`](docs/theory.md). Research write-up: [`docs/research_safe_deception.md`](docs/research_safe_deception.md). Positioning against prior work: [`docs/related_work.md`](docs/related_work.md). Code: [`ml/safe_deception.py`](ml/safe_deception.py).

**Results on a public benchmark.** CERT Insider Threat r4.2: 4.13 M logon, USB, file and e-mail events grouped into 1.44 M sessions, the gate re-deciding at every event. Time-ordered calibration (earlier sessions calibrate, later ones evaluate), α = 1 %, mean of 5 seeds. *Roles above α* counts role-seeds whose rate is significantly above α with users as clusters (sessions of one person are not independent), over roles with at least 5 users:

| Detector | Rule | Legitimate sessions deceived | Roles above α | Worst role | Malicious sessions deceived |
|---|---|---|---|---|---|
| Isolation Forest | **per-role gate** | 0.96 % | **0 / 145** | 1.48 % | 3.4 % |
| Isolation Forest | shared threshold | 0.99 % | 5 / 145 | 13.42 % | 1.6 % |
| XGBoost | **per-role gate** | 1.01 % | **0 / 145** | 6.68 % | 66.3 % |
| XGBoost | shared threshold | 0.77 % | 5 / 145 | 8.48 % | 68.4 % |
| XGBoost | per-event conformal | 1.39 % | 10 / 145 | 16.11 % | 75.2 % |

The overall rate matches α, and the per-role gate leaves no role of five or more people significantly above it, with either detector; a shared threshold and per-event calibration do. The one-decision-per-day experiment agrees (0 / 145 for the per-role gate at α = 1 %; the XGBoost one-decision-per-day run shows 5 / 145 at α = 0.1 and 6 / 145 at α = 0.05, see `evaluation/CERT_SESSIONS.md`). What remains is individual: in roles of two or three people, one person whose behaviour changes between calibration and evaluation can push the role's rate up (XGBoost worst role 6.7 %; one user goes from 5 of 355 sessions deceived to 62 of 381). The detector with the lowest false-deception rates also catches few insiders. Details: [`evaluation/CERT_SESSIONS.md`](evaluation/CERT_SESSIONS.md), [`evaluation/CERT_R42.md`](evaluation/CERT_R42.md) and the analysis in [`docs/research_safe_deception.md`](docs/research_safe_deception.md#33-cert-insider-threat-r42-public-benchmark).

**Other findings.**
- On **WUSTL-EHMS-2020** (a public healthcare network testbed), XGBoost reaches F1 1.00 only because of identifier columns (addresses, ports, MACs). Without them F1 is 0.71. [`evaluation/WUSTL_EHMS.md`](evaluation/WUSTL_EHMS.md)
- Calibrating on single events instead of whole sessions fails: on the simulator (regenerated 2026-12-02 with the retrained models) it deceives 98.6 % of legitimate sessions at α = 0.1 and 91.9 % at α = 0.05, against 9.8 % and 5.0 % for the per-role session-level gate. Under a behaviour drift (legitimate read rates ×1.8) the bound is exceeded with a stale calibration (2.1 % with XGBoost and 6.9 % with the Isolation Forest, at α = 1 %), and recalibrating on the last 7 days restores it (0.9 %). [`evaluation/DECEPTION.md`](evaluation/DECEPTION.md)
- An attacker who knows the thresholds must slow loud attacks (brute force, DDoS, fast exfiltration) to near-normal behaviour to avoid deception, while already-slow attacks evade cheaply. Per-role thresholds can be exploited by an attacker who controls an account of the most permissive role. [`evaluation/ADAPTIVE.md`](evaluation/ADAPTIVE.md)

---

## How it works

```mermaid
flowchart LR
  subgraph ehr [EHR server]
    W[Node.js web app] -->|signed raw events| L[events.jsonl]
  end
  subgraph sentinel [Live sentinel]
    L --> F[Windowed features<br/>per user and IP]
    F --> M[Calibrated XGBoost<br/>+ Isolation Forest<br/>+ rule layer]
    M --> T[Tier: Low / Medium / High]
  end
  subgraph respond [Response]
    T -->|Low| R1[Log]
    T -->|Medium| R2[Throttle, lock account]
    T -->|High| R3[Admin approval with MFA<br/>then block / snapshot]
    M --> G[Conformal deception gate]
    G --> D[Decoy records or noise]
  end
  R1 & R2 & R3 & D --> A[Hash-chained audit log]
  A --> Q[Review queue] --> RT[Retraining]
```

| Component | Where |
|---|---|
| EHR web app (the system being protected) | `webapp/` |
| Live sentinel: tails events, builds features, scores | `core/live_sentinel.py`, `ml/features.py`, `ml/scoring_matrix.py` |
| Tiered response with dry-run mode and rollback | `core/self_healing_responder.py`, `core/response_adapters.py` |
| Deception: decoy records, noise, conformal gate | `deception/`, `ml/safe_deception.py` |
| Dashboard backend (Flask) and frontend (React, TypeScript) | `api/dashboard.py`, `frontend/` |
| Security: MFA for every user, sessions, signed events, audit-chain anchoring | `security/`, `api/dashboard.py` |
| Privacy: pseudonymised display, crypto-shredding | `privacy/` |

Security notes: every user enrols in TOTP MFA; sessions are stored hashed with an idle timeout; automatic account lockouts expire after 15 minutes; response actions run in dry-run mode by default (`SENTIHEALTH_DRY_RUN=1`). Configuration is through the environment variables listed in [`.env.example`](.env.example).

---

## Detection models

No public dataset of hospital EHR access logs with labelled attacks exists, so `ml/simulate_events.py` generates minute-level activity for 120 users over 14 days, with ten attack families including stealthy ones (low-and-slow brute force, slow exfiltration, off-hours insider access). One family, `credential_stuffing`, is held out of training. Models are trained with a temporal split (70 % train, 15 % validation and calibration, 15 % test) on 29 windowed features per user and IP.

Test period (49,294 rows: 48,601 Low, 526 Medium, 167 High), **synthetic data**. The simulator was changed on 2026-12-02 so that staff log in many times a day and workstations have different CPU levels (the first version logged in once a day and made a real EHR look abnormal). That made the test set harder, so these numbers are lower than in earlier versions:

| System | Macro F1 | High-tier recall | High-tier precision |
|---|---|---|---|
| XGBoost, calibrated | 0.879 | 0.958 | 0.693 |
| XGBoost + cost policy | 0.882 | 0.988 | 0.688 |
| Random Forest, calibrated, + cost policy (selected by `ml/train.py` on validation macro-F1; single seed) | 0.977 | 0.988 | 0.988 |
| Expert rules only | 0.475 | 0.976 | 0.335 |

The Random Forest's lead in this table is mostly one seed: over 7 seeds the macro-F1 difference is +0.02 (95 % CI -0.01 to +0.05) and High precision +0.08 (CI -0.04 to +0.19), and campaign-level detection is equal. No leakage was found (`evaluation/RF_VS_XGB.md`). Treat the two models as equivalent on this data; `ml/train.py` currently picks the Random Forest, and picked it in 5 of 7 seeds.

These numbers show the pipeline works on data written by the same author as the features; they are not evidence of performance in a real hospital. Full report: [`evaluation/REPORT.md`](evaluation/REPORT.md).

---

### What each tier does

(The same table, the current settings, the gate's calibration progress, the OpenEMR result and every study report are shown in the dashboard under **Models & Research -> Model & evidence**.)

| Tier | Meaning | Action |
|---|---|---|
| Low | normal for this user and address | log only |
| Medium | unusual, or a rule fired (4-15 failed logins, or an unsupervised-detector flag) | restrict and alert an analyst |
| High | model, rule or range guard says attack | throttle and wait for a human; the deception gate can serve decoys once its threshold is calibrated |

The range guard raises an event to High when its 5-minute or 1-hour chart reads or export volume is more than 3 times the 99.9th percentile of normal training rows (`models/decision_policy.json`).

---

## Quickstart

### With Docker

```bash
docker compose up --build
```

Dashboard backend on `http://localhost:5001`, frontend on `http://localhost:4173`, EHR web app on `http://localhost:3000`.

### Locally

Python 3.12+ and Node.js 18+.

```bash
bash scripts/setup.sh && source .venv/bin/activate
python3 ml/simulate_events.py && python3 ml/train.py   # about 2 minutes
python3 api/dashboard.py                               # backend on :5001
```

In other terminals:

```bash
cd webapp && node app.js                    # EHR web app on :3000
SENTIHEALTH_TEST_MODE=1 python3 core/live_sentinel.py   # scores events; test mode accepts the attack scripts' events
cd frontend && npm install && npm run dev   # dashboard UI
```

On first start the dashboard opens a **setup page** that makes you choose an admin password and enrol MFA. Then run an attack simulation, for example `python3 attack_scripts/exfiltration.py`, and watch it being detected on the dashboard.

### Protecting a real EHR (OpenEMR)

The Node web app is a stand-in. `deploy/openemr` runs OpenEMR, an open-source EHR, and SentiHealth reads its own audit log; staff roles come from OpenEMR's access groups. Needs Docker; first start downloads about 1.5 GB.

```bash
cd deploy/openemr && python3 make_env.py && docker compose up -d && cd ../..   # EHR on https://localhost:9300
python3 core/openemr_adapter.py                                                 # OpenEMR audit log -> sentinel
OPENEMR_INSECURE_TLS=1 python3 deception/fhir_proxy.py                          # Mirage in front of the FHIR API, :9400
```

Failed logins and chart views in OpenEMR then appear on the dashboard like the web app's events. The FHIR proxy serves synthetic Patients with canary identifiers to authenticated callers the sentinel has flagged, and forwards everything else. OpenEMR's FHIR API must be enabled (Administration → Globals → Connectors) and an OAuth client registered for API traffic.

### Tests

```bash
python3 -m pytest -q                 # 123 backend tests
cd frontend && npm test              # 109 frontend tests (Vitest)
```

GitHub Actions trains the models and runs both suites, plus dependency audits, on every push.

---

## Reproducing the experiments

| Experiment | Command | Output |
|---|---|---|
| Detection models (synthetic) | `python3 ml/simulate_events.py && python3 ml/train.py && python3 ml/evaluate.py` | `evaluation/REPORT.md` |
| Deception gate (synthetic) | `python3 ml/experiments/deception_guarantee.py --seeds 5` | `evaluation/DECEPTION.md` |
| WUSTL-EHMS-2020 | `bash scripts/fetch_datasets.sh wustl && python3 ml/datasets/wustl_ehms.py` | `evaluation/WUSTL_EHMS.md` |
| CERT r4.2 | `bash scripts/fetch_datasets.sh cert && python3 ml/datasets/cert_r42.py all` | `evaluation/CERT_R42.md` |
| CERT r4.2 feature ablation | `python3 ml/datasets/cert_r42.py experiment --ablation scenario_web` | `evaluation/CERT_R42_NO_SCENARIO_WEB.md` |
| CERT r4.2 event-level sessions | `python3 ml/datasets/cert_sessions.py` (after `cert_r42.py all`) | `evaluation/CERT_SESSIONS.md` |
| Adaptive attacker (synthetic) | `python3 ml/experiments/adaptive_attacker.py` | `evaluation/ADAPTIVE.md` |
| Black-box attacker (synthetic) | `python3 ml/experiments/blackbox_attacker.py --seed 0` (seeds 0-5, then `--aggregate`) | `evaluation/BLACKBOX_ATTACKER.md` |
| Baselines and ablations (synthetic) | `python3 ml/experiments/baselines_ablation.py --seeds 5` | `evaluation/BASELINES.md` |
| Deception gate vs population size | `python3 ml/experiments/gate_scaling.py run --sizes 120 300 600 1200 --seeds 8` then `cert`, `report` | `evaluation/GATE_SCALING.md` |
| Random Forest vs XGBoost, average | `python3 ml/experiments/rf_vs_xgb.py` and `ml/experiments/ensemble_avg.py` | `evaluation/RF_VS_XGB.md`, `evaluation/MODEL_CHOICE.md` |
| Unsupervised layer variants | `python3 ml/experiments/unsupervised_layer.py` | `evaluation/UNSUPERVISED_LAYER.md` |
| OpenEMR end to end | see "Protecting a real EHR"; `python3 ml/experiments/openemr_eval.py --minutes 20 --warmup 60` | `evaluation/OPENEMR.md` |

Public datasets are not redistributed; the fetch script downloads them from their original sources. CERT r4.2 is a 4.8 GB download; the archive can be deleted after extraction.

---

## Repository layout

```
SentiHealth/
├── api/            Flask dashboard backend
├── frontend/       React + TypeScript dashboard
├── webapp/         Node.js EHR server (the system being protected)
├── core/           live sentinel, response engine, incidents, review queue
├── ml/             features, training, scoring, conformal deception gate
│   ├── datasets/       public-benchmark loaders (CERT r4.2, WUSTL-EHMS-2020)
│   └── experiments/    deception gate, baselines, adaptive and black-box attackers, OpenEMR evaluation
├── deception/      decoy records and noise (Mirage)
├── security/       sessions, signed events, audit-chain anchoring, secrets
├── privacy/        pseudonymisation, crypto-shredding
├── notifications/  console, SMTP and Telegram alerting
├── evaluation/     measured results (Markdown reports and raw JSON)
├── attack_scripts/ attack simulations for end-to-end testing
├── scripts/        setup, dataset download, backups, recovery, monitoring
├── tests/          pytest suite
├── config/         thresholds, policies, roster (secrets are created at first run)
├── models/         model manifest and decision policy (trained models are not committed)
├── deploy/         Dockerfiles
└── docs/           presentation guide (PRESENTATION_GUIDE.md), research note, theory (proofs), related work, known issues
```

---

## Limitations

- **Simulated activity, no live hospital data.** The detection models are trained and evaluated on simulated hospital activity. The deception gate is also evaluated on two public datasets (CERT r4.2, which is itself synthetic, and WUSTL-EHMS-2020). SentiHealth has not been run on logs from a hospital in production.
- **The live deception gate is off until it has data.** `models/deception_gate.json` has an infinite threshold until about 99 verified-legitimate sessions per role (about 142 with the default 0.7 margin) exist; your live threat log has no roles, so only the pooled threshold applies. Live calibration excludes sessions that reached High, which biases the realised rate above α in a way Proposition 3 does not cover.
- **Settings tuned on the simulator.** The range guard (3 times the 99.9th percentile of simulated normal volume), the sustained-flag counts and the Isolation-Forest thresholds come from the simulator. A real hospital's bulk exports and batch jobs will exceed those limits: retrain on the site's own data before relying on High alarms.
- **The OpenEMR result is one run.** 12 scripted staff, 242 steady-state staff events and 10 attack identities; the design choices followed earlier looks at the same traffic (five versions are kept), the run depends on per-actor forged X-Forwarded-For addresses (`OPENEMR_TRUST_FORWARDED=1`, off by default) and a lab container's CPU.
- **The guarantee needs exchangeability.** It assumes future legitimate sessions resemble the calibration sessions. Under drift it can be exceeded until the gate is recalibrated.
- **Single-node audit log.** Hash chaining and anchoring make tampering detectable, not impossible, for an attacker with root on the host.
- **Measured on a real EHR, but with scripted staff.** `deploy/openemr` protects OpenEMR 7.0.3 through its audit log and its FHIR API (see above). Scoring one recorded 80-minute run (27,602 log rows, 12 scripted staff, 10 attack identities): none of the 12 staff accounts ever reached Medium or High; all 10 attack identities reached at least Medium and 9 reached High (brute force in 4 s, credential stuffing in about 80 s, fast stolen logins in 83-136 s). The slow stolen login stayed at Medium. The thresholds were set on the simulator, not on this traffic. Five versions of this measurement, including the earlier models that flagged staff heavily, are in `evaluation/OPENEMR.md`. The staff and the 80 patients are invented, so this is not hospital data.

## License

MIT, see [`LICENSE`](LICENSE).
