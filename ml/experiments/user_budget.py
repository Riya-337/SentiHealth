#!/usr/bin/env python3
"""
user_budget.py — the per-role conformal gate plus a per-user deception budget, on CERT r4.2 sessions.

Problem it addresses (evaluation/CERT_SESSIONS.md): the per-role gate keeps every role of 5+ users at
alpha, but one person whose behaviour changes between calibration and evaluation can be deceived again
and again (one user: 5 of 355 sessions deceived during calibration, 62 of 381 afterwards), which also
drags small roles above alpha.

Rule: a user is deceived at most B times in any 30 days (ml/safe_deception.py: user_budget). A session
the gate flags beyond the budget is escalated to a human analyst instead of served decoys. The budget
only removes deceptions, so the gate's per-role bound still holds; it adds a per-user bound that does
not need exchangeability. The cost is attacks that are escalated instead of deceived.

Same data, detectors, time-ordered protocol and statistics as ml/datasets/cert_sessions.py.

    python3 ml/experiments/user_budget.py [--seeds 5]
Writes evaluation/user_budget.json and evaluation/USER_BUDGET.md.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone

import numpy as np
import pandas as pd

_HERE = os.path.dirname(os.path.abspath(__file__))
_ML = os.path.dirname(_HERE)
_ROOT = os.path.dirname(_ML)
for p in (_ROOT, _ML, _HERE, os.path.join(_ML, "datasets")):
    if p not in sys.path:
        sys.path.insert(0, p)
import cert_sessions as cs  # noqa: E402
from deception_guarantee import excess, excess_users, session_summary  # noqa: E402
from safe_deception import DeceptionGate, user_budget  # noqa: E402

ALPHAS = [0.05, 0.01]
BUDGETS = [None, 5, 3, 2, 1]          # None = gate alone
WINDOW = np.timedelta64(30, "D")
OUT = os.path.join(_ROOT, "evaluation")


def evaluate(ts: pd.DataFrame, hit: np.ndarray, alpha: float) -> dict:
    legit = ~ts.a.to_numpy()
    per_user = pd.Series(hit[legit]).groupby(ts.u.to_numpy()[legit]).sum()
    return {"legit_deceived": float(hit[legit].mean()), "legit_deceived_count": int(hit[legit].sum()), "legit_sessions": int(legit.sum()),
            "malicious_deceived": float(hit[~legit].mean()),
            "max_deceptions_one_user": int(per_user.max()),
            "excess": excess(hit[legit], ts.g.to_numpy()[legit], alpha),
            "excess_users": excess_users(hit[legit], ts.g.to_numpy()[legit], ts.u.to_numpy()[legit], alpha)}


def run_seed(E: pd.DataFrame, feats: list[str], seed: int) -> dict:
    t0 = time.time()
    start, tr, S = cs.train_detectors(E, feats, seed)
    mid = start[~tr].quantile(0.5)
    cal_mask, test_mask = ~tr & (start < mid).to_numpy(), ~tr & (start >= mid).to_numpy()
    res = {"seed": seed, "detectors": {}}
    for det, sc in S.items():
        D = pd.DataFrame({"sess": E["sess"].to_numpy(), "score": sc, "is_attack": E["sess_mal"].to_numpy(), "group": E["group"].to_numpy(),
                          "user": E["user"].to_numpy(), "attack_family": "normal", "start": start.to_numpy()})
        cal, test = session_summary(D[cal_mask]), session_summary(D[test_mask])
        test = test.join(D[test_mask].groupby("sess")["start"].first())
        legit_cal = cal[~cal.a]
        block = {}
        for alpha in ALPHAS:
            gate = DeceptionGate(alpha_noise=alpha, alpha_full=alpha).fit(legit_cal.m.to_numpy(), legit_cal.g.to_numpy())
            tau = test.g.map(lambda g: gate.thresholds(g)[0]).to_numpy(float)
            hit = test.m.to_numpy() > tau
            block[str(alpha)] = {}
            for b in BUDGETS:
                kept = hit if b is None else user_budget(test.u.to_numpy(), test.start.to_numpy(), hit, b, WINDOW)
                r = evaluate(test, kept, alpha)
                r["malicious_escalated"] = float((hit & ~kept)[test.a.to_numpy()].mean())
                block[str(alpha)]["gate" if b is None else f"B={b}"] = r
        res["detectors"][det] = block
    res["seconds"] = round(time.time() - t0, 1)
    print(f"  seed {seed} done in {res['seconds']}s", flush=True)
    return res


def _pct(x: float) -> str:
    return f"{100 * x:.2f} %"


def write_report(runs: list[dict], info: dict) -> None:
    with open(os.path.join(OUT, "user_budget.json"), "w") as f:
        json.dump({"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "info": info,
                   "window_days": int(WINDOW / np.timedelta64(1, "D")), "runs": runs}, f, separators=(",", ":"), default=float)
    md = ["# Per-user deception budget on CERT r4.2 (time-ordered)", "",
          f"Per-role conformal gate, then at most B deceptions per user in any {int(WINDOW / np.timedelta64(1, 'D'))} days; flagged sessions "
          "beyond the budget go to a human analyst instead of decoys. Same data, detectors and protocol as `CERT_SESSIONS.md`. "
          f"Mean of {len(runs)} seeds; rates pooled over seeds. 'Worst role' averages each role over seeds and takes the maximum; "
          "'roles above alpha' counts role-seeds significantly above alpha with users as clusters (roles of 5+ users), and without "
          "clustering in brackets. 'Most deceptions, one user' is the largest number of deceived legitimate sessions any single user "
          "received in the evaluation period (2011-01 to 2011-05, about five months, so at most B x 5 under the budget), maximum "
          "over seeds. 'Legit escalated' is the share of legitimate sessions the gate flagged that the budget sends to an analyst "
          "instead (analyst workload).", ""]
    for det in runs[0]["detectors"]:
        md += [f"## Detector: {det}", "",
               "| alpha | rule | legit deceived | worst role | roles above alpha | most deceptions, one user | legit escalated | malicious deceived | malicious escalated to analyst |",
               "|---|---|---|---|---|---|---|---|---|"]
        for a in runs[0]["detectors"][det]:
            for rule in runs[0]["detectors"][det][a]:
                bs = [r["detectors"][det][a][rule] for r in runs]
                per: dict = {}
                for b in bs:
                    for g, v in b["excess"]["per_group"].items():
                        per.setdefault(g, []).append(v["rate"])
                worst = max(float(np.mean(v)) for v in per.values())
                sig_u = f"{sum(b['excess_users']['n_significant'] for b in bs)} / {sum(b['excess_users']['n_groups'] for b in bs)}"
                sig = f"{sum(b['excess']['n_significant'] for b in bs)} / {sum(b['excess']['n_groups'] for b in bs)}"
                n = sum(b["legit_sessions"] for b in bs)
                rate = sum(b["legit_deceived_count"] for b in bs) / n
                gate_rate = sum(r["detectors"][det][a]["gate"]["legit_deceived_count"] for r in runs) / n
                md.append(f"| {a} | {rule} | {_pct(rate)} | {_pct(worst)} | {sig_u} ({sig}) | {max(b['max_deceptions_one_user'] for b in bs)} | {_pct(gate_rate - rate)} | "
                          f"{_pct(np.mean([b['malicious_deceived'] for b in bs]))} | {_pct(np.mean([b['malicious_escalated'] for b in bs]))} |")
        md.append("")
    with open(os.path.join(OUT, "USER_BUDGET.md"), "w") as f:
        f.write("\n".join(md) + "\n")
    print("\n".join(md))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--report-only", action="store_true", help="rewrite USER_BUDGET.md from evaluation/user_budget.json")
    args = ap.parse_args()
    if args.report_only:
        d = json.load(open(os.path.join(OUT, "user_budget.json")))
        return write_report(d["runs"], d["info"])
    E, feats, info = cs.prepare()
    print(f"{info['events']:,} events, {info['sessions']:,} sessions, {info['groups']} groups", flush=True)
    write_report([run_seed(E, feats, s) for s in range(args.seeds)], info)


if __name__ == "__main__":
    main()
