#!/usr/bin/env python3
"""
openemr_eval.py: measure the sentinel on traffic that a REAL EHR (OpenEMR 7.0.3) recorded.

What is real and what is not
  real      OpenEMR itself: the login page, password check, access groups and the audit log the sentinel reads;
            the sentinel's own code path (core/openemr_adapter.py map_row -> ml/scoring_matrix.score_event).
  scripted  The people. 12 staff accounts work at a plausible pace for the run's duration (logins, one chart open
            every 1 to 4 minutes) and 3 accounts plus 2 anonymous attackers behave as attackers. The 80 patients
            are invented. The pace is an assumption written down below, not a measurement of a hospital.

Scenarios (ground truth is the account name, written to the labels file before any scoring)
  brute_force        80 wrong passwords for "admin" in about 80 s, then stop
  cred_stuffing      6 non-existent usernames x 10 wrong passwords, spread over about 3 minutes
  stolen_fast        a stolen front-office login opens 75 charts in about 3 minutes
  stolen_stealth     a stolen nurse login opens 40 charts, one every 15 s, for 10 minutes
  stolen_bulk        a stolen physician login opens 60 charts, one every 4 s

Usage (OpenEMR running and seeded: deploy/openemr/seed_openemr.py):
    python3 ml/experiments/openemr_eval.py --minutes 20 --out evaluation/OPENEMR.md
    python3 ml/experiments/openemr_eval.py --score-only evaluation/openemr_run.json     # re-score a finished run
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
import threading
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone

import requests
import urllib3

# This experiment plays the part of a reverse proxy in front of OpenEMR: every actor sends its own X-Forwarded-For
# address, which OpenEMR logs as "172.18.0.1 (10.20.1.10)". The adapter reads that address only when this is set.
os.environ.setdefault("OPENEMR_TRUST_FORWARDED", "1")
urllib3.disable_warnings()
_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(_HERE))
for p in (_ROOT, os.path.join(_ROOT, "core"), os.path.join(_ROOT, "ml"), os.path.join(_ROOT, "security"), os.path.join(_ROOT, "deploy", "openemr")):
    if p not in sys.path:
        sys.path.insert(0, p)

BASE = os.environ.get("OPENEMR_BASE", "https://localhost:9300")
PASSWORDS = os.path.join(_ROOT, "deploy", "openemr", ".staff_passwords.json")
N_PATIENTS = 80
# Working pace of legitimate staff, seconds between chart opens (an assumption, see the module docstring)
PACE = {"Physicians": (60, 150), "Clinicians": (75, 200), "Front Office": (150, 240)}
SHRINK = 1.0   # --smoke shortens every wait and attack so the pipeline can be tried in a few minutes
# Source addresses (a proxy would supply them): staff work inside the hospital network, attackers mostly come from outside,
# and the stealthy stolen login is used from an INSIDE address (a compromised workstation), which is the harder case.
LEGIT_NET = {"Physicians": 1, "Clinicians": 2, "Front Office": 3}
ATTACK_IP = {"brute_force": "198.51.100.7", "cred_stuffing": "198.51.100.8", "stolen_fast": "203.0.113.21",
             "stolen_bulk": "203.0.113.23", "stolen_stealth": "10.20.2.99"}
NEUTRAL_CPU = 0.3   # about the normal level in the training data: makes the CPU feature uninformative
ATTACKS = {
    "admin": "brute_force",
    "dr.cohen": "stolen_bulk",
    "nurse.berg": "stolen_stealth",
    "desk.ahmed": "stolen_fast",
    **{u: "cred_stuffing" for u in ("jsmith", "mjones", "sysadmin", "root", "doctor", "nurse01")},
}


def _session(ip: str) -> requests.Session:
    s = requests.Session()
    s.verify = False
    s.headers["X-Forwarded-For"] = ip
    return s


def _login(user: str, password: str, ip: str) -> requests.Session:
    s = _session(ip)
    s.get(f"{BASE}/interface/login/login.php?site=default", timeout=30)
    s.post(f"{BASE}/interface/main/main_screen.php?auth=login&site=default", timeout=60,
           data={"new_login_session_management": "1", "authProvider": "Default", "authUser": user, "clearPass": password, "languageChoice": "1"})
    return s


def _open_chart(s: requests.Session, pid: int) -> None:
    s.get(f"{BASE}/interface/patient_file/summary/demographics.php?set_pid={pid}", timeout=60)


def _wrong_password(user: str, ip: str) -> None:
    s = _session(ip)
    s.get(f"{BASE}/interface/login/login.php?site=default", timeout=30)
    s.post(f"{BASE}/interface/main/main_screen.php?auth=login&site=default", timeout=60,
           data={"new_login_session_management": "1", "authProvider": "Default", "authUser": user, "clearPass": "wrong-" + str(random.random()), "languageChoice": "1"})


def _legit(user: str, group: str, pw: str, ip: str, end: float, rng: random.Random) -> None:
    time.sleep(rng.uniform(0, 60))
    try:
        s = _login(user, pw, ip)
        lo, hi = PACE[group]
        while time.time() < end - 20:
            time.sleep(rng.uniform(lo, hi) / SHRINK)
            _open_chart(s, rng.randint(1, N_PATIENTS))
    except requests.RequestException as e:
        print(f"[{user}] stopped: {e}", flush=True)


def _timed(items, seconds: float, action) -> None:
    gap = seconds / SHRINK / max(len(items), 1)
    for it in items:
        action(it)
        time.sleep(gap)


def _attack(name: str, pw: dict, start: float, rng: random.Random) -> None:
    time.sleep(max(0, start - time.time()))
    try:
        if name == "brute_force":
            _timed(range(80), 80, lambda _: _wrong_password("admin", ATTACK_IP["brute_force"]))
        elif name == "cred_stuffing":
            names = [u for u, s in ATTACKS.items() if s == "cred_stuffing"]
            seq = [u for _ in range(10) for u in names]
            _timed(seq, 180, lambda u: _wrong_password(u, ATTACK_IP["cred_stuffing"]))
        else:
            user = {"stolen_fast": "desk.ahmed", "stolen_stealth": "nurse.berg", "stolen_bulk": "dr.cohen"}[name]
            n, secs = {"stolen_fast": (75, 180), "stolen_stealth": (40, 600), "stolen_bulk": (60, 240)}[name]
            s = _login(user, pw[user], ATTACK_IP[name])
            _timed(rng.sample(range(1, N_PATIENTS + 1), min(n, N_PATIENTS)), secs, lambda pid: _open_chart(s, pid))
    except requests.RequestException as e:
        print(f"[attack {name}] stopped: {e}", flush=True)


def run_traffic(minutes: float, warmup: float) -> dict:
    import openemr_adapter as oa
    from seed_openemr import STAFF
    pw = json.load(open(PASSWORDS))
    with oa._connect().cursor() as c:
        c.execute("UPDATE users_secure SET login_fail_counter = 0, auto_block_emailed = 0")   # start from clean OpenEMR lockouts
        c.execute("DELETE FROM ip_tracking")
        c.execute("SELECT COALESCE(MAX(id), 0) AS m FROM log")
        first_id = c.fetchone()["m"]
    rng = random.Random(11)
    t0 = time.time()
    end = t0 + (warmup + minutes) * 60
    attacked_users = {"dr.cohen", "nurse.berg", "desk.ahmed"}
    threads = []
    seen: dict = defaultdict(int)
    for user, group in STAFF:
        if user in attacked_users:
            continue
        seen[group] += 1
        ip = f"10.20.{LEGIT_NET[group]}.{10 + seen[group]}"
        threads.append(threading.Thread(target=_legit, args=(user, group, pw[user], ip, end, random.Random(rng.random())), daemon=True))
    attack_start = t0 + (warmup + 0.2 * minutes) * 60
    for name in ("brute_force", "cred_stuffing", "stolen_fast", "stolen_stealth", "stolen_bulk"):
        threads.append(threading.Thread(target=_attack, args=(name, pw, attack_start + rng.uniform(0, 90), random.Random(rng.random())), daemon=True))
    cpu_series: list = []
    stop_cpu = threading.Event()

    def _sample_cpu() -> None:
        while not stop_cpu.is_set():
            cpu_series.append((time.time(), oa.container_cpu()))
            stop_cpu.wait(5)
    sampler = threading.Thread(target=_sample_cpu, daemon=True)
    sampler.start()
    print(f"[run] {len(threads)} actors: {warmup:g} min warm-up + {minutes:g} min evaluation; attacks start about {warmup + 0.2 * minutes:.1f} min in", flush=True)
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=max(1, end - time.time() + 900))
    time.sleep(3)
    stop_cpu.set()
    with oa._connect().cursor() as c:
        c.execute("SELECT COALESCE(MAX(id), 0) AS m FROM log")
        last_id = c.fetchone()["m"]
        # leave OpenEMR usable: its own lockouts (it locked "admin" after the brute force) and address blocks are cleared
        c.execute("UPDATE users_secure SET login_fail_counter = 0, auto_block_emailed = 0")
        c.execute("DELETE FROM ip_tracking")
    labels = {u: {"label": "attack", "scenario": s} for u, s in ATTACKS.items()}
    roles = {u: g for u, g in STAFF}
    for u, g in STAFF:
        labels.setdefault(u, {"label": "legit", "scenario": "normal_work"})
        labels[u]["group"] = g
    return {"first_id": first_id, "last_id": last_id, "minutes": minutes, "warmup_minutes": warmup, "labels": labels, "roles": roles,
            "pace_seconds": PACE, "cpu_series": cpu_series, "started": datetime.fromtimestamp(t0, timezone.utc).isoformat()}


def score_run(run: dict, cpu_mode: str = "neutral") -> dict:
    """Read OpenEMR's own audit log for the run, map it like the live adapter does, score every event."""
    import openemr_adapter as oa
    import scoring_matrix as sm
    conn = oa._connect()
    with conn.cursor() as c:
        roles = oa._roles(c)
        c.execute("SELECT id, date, event, user, patient_id, success, comments FROM log WHERE id > %s AND id <= %s ORDER BY id",
                  (run["first_id"], run["last_id"]))
        rows = c.fetchall()
    last_ip, endpoints = {}, {}
    per_user: dict = defaultdict(list)
    sm._WINDOWER._hist.clear()   # each scoring starts from empty histories
    series = sorted(run.get("cpu_series") or [])

    def cpu_at(epoch: float) -> float:
        if cpu_mode == "neutral" or not series:
            return NEUTRAL_CPU
        return min(series, key=lambda p: abs(p[0] - epoch))[1]

    for row in rows:
        when = row["date"].replace(tzinfo=timezone.utc).timestamp() if hasattr(row["date"], "replace") else 0.0
        ev = oa.map_row(row, last_ip, roles, endpoints, cpu_at(when))
        if not ev:
            continue
        rec = dict(ev["raw"])
        rec.setdefault("ip", ev["source_ip"])
        rec.setdefault("user_id", ev["user_id"])
        for k in ("attack_type", "asset_type", "emergency_status", "role"):
            if k in ev["features"] and k not in rec:
                rec[k] = ev["features"][k]
        res = sm.score_event(rec)
        per_user[ev["user_id"]].append({"ts": ev["timestamp"], "tier": res["tier"], "score": float(res["raw_score"]),
                                        "event": ev["endpoint"], "fail": rec["login_failures"], "reads": rec["ehr_reads"]})
    return {"rows": len(rows), "events": sum(len(v) for v in per_user.values()), "per_user": per_user}


TIER_ORDER = {"Low": 0, "Medium": 1, "High": 2}


def _row(user: str, evs: list, lab: dict) -> dict:
    peak = max(evs, key=lambda e: e["score"])
    first = lambda tier: next((i for i, e in enumerate(evs) if TIER_ORDER[e["tier"]] >= TIER_ORDER[tier]), None)
    t0 = datetime.fromisoformat(evs[0]["ts"])

    def secs(i):
        return None if i is None else (datetime.fromisoformat(evs[i]["ts"]) - t0).total_seconds()
    return {"user": user, "scenario": lab["scenario"], "group": lab.get("group", "-"), "events": len(evs),
            "peak_tier": max((e["tier"] for e in evs), key=lambda t: TIER_ORDER[t]), "peak_score": round(peak["score"], 3),
            "events_medium_plus": sum(TIER_ORDER[e["tier"]] >= 1 for e in evs), "events_high": sum(e["tier"] == "High" for e in evs),
            "first_medium_s": secs(first("Medium")), "first_high_s": secs(first("High")),
            "failures": sum(e["fail"] for e in evs), "reads": sum(e["reads"] for e in evs)}


def summarise(run: dict, scored: dict) -> dict:
    """attack: whole run. legit_warm: staff events in the warm-up (the first hour after their logins).
    legit_steady: staff events after the warm-up, when no login is inside the 1-hour window any more."""
    out = {"legit_warm": [], "legit_steady": [], "attack": []}
    warm_end = datetime.fromisoformat(run["started"]) + timedelta(minutes=run.get("warmup_minutes", 0))
    for user, evs in sorted(scored["per_user"].items()):
        lab = run["labels"].get(user, {"label": "attack", "scenario": "unlabelled"})
        if lab["label"] == "attack":
            out["attack"].append(_row(user, evs, lab))
            continue
        warm = [e for e in evs if datetime.fromisoformat(e["ts"]) < warm_end]
        steady = [e for e in evs if datetime.fromisoformat(e["ts"]) >= warm_end]
        if warm:
            out["legit_warm"].append(_row(user, warm, lab))
        if steady:
            out["legit_steady"].append(_row(user, steady, lab))
    return out


def _legit_line(label: str, rows: list) -> str:
    ev = sum(r["events"] for r in rows)
    med = sum(r["events_medium_plus"] for r in rows)
    hi = sum(r["events_high"] for r in rows)
    return (f"- **{label}:** {len(rows)} accounts, {ev:,} events. Scored Medium or High: **{med}** ({100 * med / max(ev, 1):.1f} %), High: **{hi}** "
            f"({100 * hi / max(ev, 1):.1f} %). Accounts that ever reached Medium+: **{sum(r['peak_tier'] != 'Low' for r in rows)} of {len(rows)}**; "
            f"High: **{sum(r['peak_tier'] == 'High' for r in rows)} of {len(rows)}**.")


def _section(md: list, title: str, intro: str, scored: dict, summ: dict) -> None:
    A = summ["attack"]
    caught = [r for r in A if r["peak_tier"] in ("Medium", "High")]
    hi_caught = [r for r in A if r["peak_tier"] == "High"]
    md += [f"## {title}", "", intro, "",
           _legit_line("Legitimate staff, steady state (after the warm-up hour)", summ["legit_steady"]),
           _legit_line("Legitimate staff, warm-up (the first hour after their logins)", summ["legit_warm"]),
           f"- **Attack identities:** {len(A)}. Reached Medium or High: **{len(caught)} of {len(A)}**; reached High: **{len(hi_caught)} of {len(A)}**.", "",
           "| Identity | Scenario | Events | Peak tier | Peak score | First Medium after | First High after | Wrong passwords | Charts opened |", "|---|---|---|---|---|---|---|---|---|"]
    f = lambda v: "never" if v is None else f"{v:.0f} s"
    for r in sorted(A, key=lambda r: (r["scenario"], r["user"])):
        md.append(f"| {r['user']} | {r['scenario']} | {r['events']} | {r['peak_tier']} | {r['peak_score']} | {f(r['first_medium_s'])} | {f(r['first_high_s'])} | {r['failures']} | {r['reads']} |")
    md += ["", "Staff, steady state:", "", "| Staff account | Group | Events | Peak tier | Peak score | Events Medium+ | Events High | Charts opened |", "|---|---|---|---|---|---|---|---|"]
    for r in summ["legit_steady"]:
        md.append(f"| {r['user']} | {r['group']} | {r['events']} | {r['peak_tier']} | {r['peak_score']} | {r['events_medium_plus']} | {r['events_high']} | {r['reads']} |")
    md.append("")


def write_report(run: dict, results: dict, path: str) -> None:
    any_scored = next(iter(results.values()))[0]
    md = [f"# Detection on OpenEMR traffic ({run['started'][:10]})", "",
          "The sentinel scored the audit log of a real OpenEMR 7.0.3 (its login, access groups and audit log) through the same code path as the "
          "live sentinel (`core/openemr_adapter.py` -> `ml/scoring_matrix.py`). **The people are scripted and the 80 patients are invented**: this shows "
          "that the pipeline works against a real EHR and how models trained on simulated activity carry over to it. It is not a measurement on a hospital.", "",
          f"Run: {run.get('warmup_minutes', 0):g} minutes of warm-up (staff log in at the start) + {run['minutes']:g} minutes of evaluation with the attacks, {any_scored['rows']:,} OpenEMR log rows -> {any_scored['events']:,} sentinel events. Legitimate pace (an assumption): a chart "
          f"opened every {PACE['Physicians'][0]}-{PACE['Physicians'][1]} s (physicians), {PACE['Clinicians'][0]}-{PACE['Clinicians'][1]} s (clinicians), "
          f"{PACE['Front Office'][0]}-{PACE['Front Office'][1]} s (front office). Staff connect from 10.20.x.x, attackers from outside addresses "
          "(one stolen login from an inside address).", ""]
    titles = {"neutral": ("A. Audit-log signals only (CPU set to a neutral 0.3)",
                          "OpenEMR's audit log has no CPU figure, so here the CPU feature carries no information. This is what the sentinel can see from the log alone."),
              "measured": ("B. With the EHR container's measured CPU",
                           "CPU read from `docker stats` every 5 s. A lab container idles near 0, far below the ~0.3 the models saw as normal in training, so this shows the "
                           "cost of a feed that does not look like the training data.")}
    for mode, (scored, summ) in results.items():
        _section(md, *titles[mode], scored, summ)
    md += ["## How to read this", "",
           "- Misses and false alarms are shown, not hidden. The attacks differ in how loud they are; the slow stolen login from an inside address is the hardest.",
           "- Differences between A and B come from one feature (CPU), which shows how much the models depend on telemetry the EHR's own log does not provide.",
           "- 12 legitimate accounts is far too few to calibrate the per-role deception gate (about 100 sessions per role are needed for alpha = 1 %), so the gate "
           "stays off here by design; its guarantee is evaluated on CERT r4.2 (`evaluation/CERT_SESSIONS.md`).",
           "- Pace, addresses and attack shapes are choices made in `ml/experiments/openemr_eval.py`; a real hospital's rhythm would differ.", "",
           "Reproduce: `cd deploy/openemr && docker compose up -d`, `python3 deploy/openemr/seed_openemr.py`, then "
           f"`python3 ml/experiments/openemr_eval.py --minutes {run['minutes']:g} --warmup {run.get('warmup_minutes', 0):g} --out evaluation/OPENEMR.md`."]
    with open(path, "w") as fh:
        fh.write("\n".join(md) + "\n")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--minutes", type=float, default=20, help="length of the evaluation phase, after the warm-up")
    ap.add_argument("--warmup", type=float, default=60, help="minutes of legitimate work before the attacks (staff log in at the start, so the first hour after a login is separated from the steady state)")
    ap.add_argument("--smoke", action="store_true", help="shrink all waits 8x (pipeline check only; not for results)")
    ap.add_argument("--out", default=os.path.join(_ROOT, "evaluation", "OPENEMR.md"))
    ap.add_argument("--score-only", help="re-score the run described by this JSON file")
    a = ap.parse_args()
    global SHRINK
    SHRINK = 8.0 if a.smoke else 1.0
    raw_path = os.path.join(os.path.dirname(a.out), "openemr_run.json")
    if a.score_only:
        run = json.load(open(a.score_only))["run"]
    else:
        run = run_traffic(a.minutes, a.warmup)
        json.dump({"run": run}, open(raw_path, "w"), indent=2)
    results = {}
    for mode in ("neutral", "measured"):
        scored = score_run(run, mode)
        results[mode] = (scored, summarise(run, scored))
    json.dump({"run": run, "summary": {m: r[1] for m, r in results.items()}}, open(raw_path, "w"), indent=2)
    write_report(run, results, a.out)
    print(f"wrote {a.out}")


if __name__ == "__main__":
    main()
