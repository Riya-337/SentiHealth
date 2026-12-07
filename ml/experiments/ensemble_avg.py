#!/usr/bin/env python3
"""
ensemble_avg.py - is the AVERAGE of the calibrated RF and calibrated XGBoost better (and more stable) than either alone?

Same protocol as ml/experiments/rf_vs_xgb.py (it imports that file's data, split, model-fitting and metric code):
cost policy, temporal 70/15/15 split, held-out credential_stuffing, seeds 0-7 (each seed is a new simulation).
Systems: rf, xgb, avg (0.5/0.5), wavg (RF weight on a 0..1 grid in steps of 0.1 chosen on validation macro-F1,
ties to the weight closest to 0.5), valpick (train.py's rule: the model with the higher validation macro-F1).
A stacked model is not tried: its meta-learner would have to be fitted on the validation rows that already fit the
isotonic calibration (no clean data left on a 15 % validation period), so it is not cheap and not honest here.

    python ml/experiments/ensemble_avg.py run --seeds 0 1 2 3 4 5 6 7
    python ml/experiments/ensemble_avg.py aggregate        # writes evaluation/MODEL_CHOICE.json (numbers only)
Scratch: <system temp dir>/sentihealth/rfxgb/ens_seed*.json. Synthetic data only.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

import numpy as np
import pandas as pd
from scipy import stats

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
import rf_vs_xgb as R  # noqa: E402  (also puts ml/ and the root on sys.path)
from sklearn.calibration import CalibratedClassifierCV  # noqa: E402
from sklearn.frozen import FrozenEstimator  # noqa: E402
from sklearn.metrics import f1_score  # noqa: E402
from features import FEATURE_NAMES  # noqa: E402
from evaluate import cost_policy  # noqa: E402
from train import _calibrate  # noqa: E402

SCRATCH = R.SCRATCH
C = R.C
GRID = [round(0.1 * i, 1) for i in range(11)]
SYSTEMS = ["rf", "xgb", "avg", "wavg", "valpick"]
METRICS = ["macro_f1", "high_precision", "high_recall", "medium_precision", "medium_recall", "logloss", "ece",
           "det_all", "det_high", "det_medium", "hold_camp_detect", "hold_row_detect"]


def fit(Xtr, ytr, Xva, yva, seed):
    """R.fit_models, but calibrating through train._calibrate so a validation period without Medium does not crash."""
    orig = R.CalibratedClassifierCV
    class _Shim:  # route fit_models' two calibrations through the fallback
        def __init__(self, est, method="isotonic"):
            self.est = est.estimator if hasattr(est, "estimator") else est
        def fit(self, X, y):
            return _calibrate(self.est, X, y, "model")
    R.CalibratedClassifierCV = _Shim
    try:
        return R.fit_models(Xtr, ytr, Xva, yva, seed)
    finally:
        R.CalibratedClassifierCV = orig


def one_seed(seed: int) -> dict:
    F = R.get_features(seed)
    tr, va, te = R.split_masks(F, "temporal", seed)
    y_all = F["tier_label"].to_numpy(dtype=int)
    X_all = F[FEATURE_NAMES].to_numpy(dtype=float)
    M = fit(X_all[tr], y_all[tr], X_all[va], y_all[va], seed)
    yv = y_all[va]
    Pv = {"rf": M["rf_cal"].predict_proba(X_all[va]), "xgb": M["xgb_cal"].predict_proba(X_all[va])}
    val_f1 = {w: f1_score(yv, cost_policy(w * Pv["rf"] + (1 - w) * Pv["xgb"], C), average="macro", labels=[0, 1, 2]) for w in GRID}
    best = max(val_f1.values())
    w_sel = min([w for w in GRID if val_f1[w] >= best - 1e-12], key=lambda w: abs(w - 0.5))
    T = F[te].reset_index(drop=True)
    y = y_all[te]
    Pt = {"rf": M["rf_cal"].predict_proba(X_all[te]), "xgb": M["xgb_cal"].predict_proba(X_all[te])}
    pick = "rf" if M["rf_val_f1"] > M["xgb_val_f1"] else "xgb"
    Pt["avg"] = 0.5 * (Pt["rf"] + Pt["xgb"])
    Pt["wavg"] = w_sel * Pt["rf"] + (1 - w_sel) * Pt["xgb"]
    Pt["valpick"] = Pt[pick]
    H = F[F["attack_family"].to_numpy() == R.HOLDOUT].reset_index(drop=True)
    Ph = {"rf": M["rf_cal"].predict_proba(H[FEATURE_NAMES].to_numpy(float)), "xgb": M["xgb_cal"].predict_proba(H[FEATURE_NAMES].to_numpy(float))}
    Ph["avg"] = 0.5 * (Ph["rf"] + Ph["xgb"])
    Ph["wavg"] = w_sel * Ph["rf"] + (1 - w_sel) * Ph["xgb"]
    Ph["valpick"] = Ph[pick]
    hc = H["campaign_id"].astype(str).to_numpy()
    preds = {k: cost_policy(P, C) for k, P in Pt.items()}
    camp = R.campaign_table(T, preds)
    out = {"seed": seed, "val_tier_counts": np.bincount(yv, minlength=3).tolist(), "test_tier_counts": np.bincount(y, minlength=3).tolist(),
           "val_f1": {"rf": M["rf_val_f1"], "xgb": M["xgb_val_f1"]}, "pick": pick, "w_selected": w_sel,
           "n_campaigns": len(camp), "systems": {}}
    for k in SYSTEMS:
        m = R.prf(y, preds[k])
        q = R.prob_quality(y, Pt[k])
        ph = cost_policy(Ph[k], C)
        e = {x: m[x] for x in ("macro_f1", "high_precision", "high_recall", "medium_precision", "medium_recall")}
        e.update(logloss=q["logloss"], ece=q["ece"])
        e["det_all"] = float(np.mean([c[k]["detected"] for c in camp]))
        for nm, t in (("det_high", 2), ("det_medium", 1)):
            sel = [c[k]["detected"] for c in camp if c["tier"] == t]
            e[nm] = float(np.mean(sel)) if sel else None
        e["hold_camp_detect"] = float(pd.Series(ph >= 1).groupby(hc).any().mean())
        e["hold_row_detect"] = float((ph >= 1).mean())
        e["n_campaigns_high"] = sum(c["tier"] == 2 for c in camp)
        out["systems"][k] = e
    # a rough pooled count of campaigns detected, for pooled campaign-level rates
    out["camp_rows"] = [{"tier": c["tier"], **{k: c[k]["detected"] for k in SYSTEMS}} for c in camp]
    return out


def stage_run(a):
    for s in a.seeds:
        path = os.path.join(SCRATCH, f"ens_seed{s}.json")
        if os.path.exists(path) and not a.force:
            continue
        t0 = time.time()
        r = one_seed(s)
        json.dump(r, open(path, "w"))
        S = r["systems"]
        print(f"[seed {s}] pick {r['pick']} w_sel {r['w_selected']} | macroF1 rf {S['rf']['macro_f1']:.3f} xgb {S['xgb']['macro_f1']:.3f} "
              f"avg {S['avg']['macro_f1']:.3f} wavg {S['wavg']['macro_f1']:.3f} | {time.time()-t0:.0f}s", flush=True)


def ci(d):
    d = np.asarray(d, float)
    n = len(d)
    if n < 2:
        return [float(d.mean()), float("nan"), float("nan")]
    se = d.std(ddof=1) / np.sqrt(n)
    h = stats.t.ppf(0.975, n - 1) * se
    return [float(d.mean()), float(d.mean() - h), float(d.mean() + h)]


def aggregate(seeds):
    R_ = [json.load(open(os.path.join(SCRATCH, f"ens_seed{s}.json"))) for s in seeds]
    out = {"seeds": seeds, "per_seed": [{k: v for k, v in r.items() if k != "camp_rows"} for r in R_], "systems": {}, "paired": {}, "stability": {}}
    for k in SYSTEMS:
        out["systems"][k] = {}
        for m in METRICS:
            v = [r["systems"][k][m] for r in R_ if r["systems"][k][m] is not None]
            if v:
                out["systems"][k][m] = {"mean": float(np.mean(v)), "sd": float(np.std(v, ddof=1)), "min": float(np.min(v)), "ci": ci(v)[1:]}
    for a, b in (("avg", "rf"), ("avg", "xgb"), ("wavg", "rf"), ("wavg", "xgb"), ("valpick", "rf"), ("valpick", "xgb"), ("rf", "xgb")):
        out["paired"][f"{a}-{b}"] = {}
        for m in METRICS:
            d = [r["systems"][a][m] - r["systems"][b][m] for r in R_ if r["systems"][a][m] is not None and r["systems"][b][m] is not None]
            if d:
                out["paired"][f"{a}-{b}"][m] = {"mean": ci(d)[0], "ci": ci(d)[1:], "better": int(sum(x > 1e-9 for x in d)), "worse": int(sum(x < -1e-9 for x in d)), "n": len(d)}
    # pooled campaign detection
    pooled = {}
    for k in SYSTEMS:
        rows = [c for r in R_ for c in r["camp_rows"]]
        pooled[k] = {"det_all": float(np.mean([c[k] for c in rows])), "n": len(rows),
                     "det_high": float(np.mean([c[k] for c in rows if c["tier"] == 2])), "det_medium": float(np.mean([c[k] for c in rows if c["tier"] == 1]))}
    out["pooled_campaigns"] = pooled
    # stability of validation macro-F1 selection
    agree = []
    for r in R_:
        t = {k: r["systems"][k]["macro_f1"] for k in ("rf", "xgb")}
        better = "tie" if abs(t["rf"] - t["xgb"]) < 1e-9 else ("rf" if t["rf"] > t["xgb"] else "xgb")
        agree.append({"seed": r["seed"], "val_pick": r["pick"], "test_better": better, "val_f1_rf": r["val_f1"]["rf"], "val_f1_xgb": r["val_f1"]["xgb"],
                      "test_f1_rf": t["rf"], "test_f1_xgb": t["xgb"], "pick_regret": max(t.values()) - t[r["pick"]]})
    out["stability"] = {"per_seed": agree, "picks_correct": int(sum(x["val_pick"] == x["test_better"] for x in agree)), "n": len(agree),
                        "picks_rf": int(sum(x["val_pick"] == "rf" for x in agree)),
                        "mean_regret_valpick": float(np.mean([x["pick_regret"] for x in agree])),
                        "mean_regret_avg_vs_best": float(np.mean([max(r["systems"]["rf"]["macro_f1"], r["systems"]["xgb"]["macro_f1"]) - r["systems"]["avg"]["macro_f1"] for r in R_])),
                        "val_f1_gap_vs_test_f1_gap_corr": float(np.corrcoef([x["val_f1_rf"] - x["val_f1_xgb"] for x in agree], [x["test_f1_rf"] - x["test_f1_xgb"] for x in agree])[0, 1])}
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=["run", "aggregate"])
    ap.add_argument("--seeds", type=int, nargs="+", default=list(range(8)))
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    if a.stage == "run":
        stage_run(a)
    else:
        res = aggregate(a.seeds)
        json.dump(res, open(os.path.join(SCRATCH, "ens_aggregate.json"), "w"), indent=1)
        print(json.dumps({k: res[k] for k in ("systems", "paired", "stability", "pooled_campaigns")}, indent=1))
