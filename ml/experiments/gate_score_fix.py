"""
gate_score_fix.py - does a tie-broken gate score plus a pooled fallback for small roles fix the two weak points of
the conformal deception gate (see evaluation/GATE_SCORE_FIX.md)?

  (1) the score is coarse: the deployed calibrated Random Forest gives P(Medium)+P(High) = 0 for ~98 % of legitimate
      sessions, so session maxima tie and the quantile threshold sits on the floor (alpha 5 %) or on the few 1.0s
      (alpha 1 %);
  (2) a role with fewer than ceil(1/alpha) calibration sessions gets tau = +inf, i.e. the gate is silently off for it.

Each cell (users x seed) simulates with ml/experiments/gate_scaling.py, trains a Random Forest (isotonic-calibrated on a
validation part of the training period, as ml/train.py does) and an Isolation Forest on the first half of the period,
scores the rest and stores one row per post-training session with the whole-session maxima of several candidate scores:

  pmh            P(Medium)+P(High)                                   what the experiments used
  pmh_iso        pmh + 0.01 * iso_rank                               tie-break by the Isolation Forest rank
  pmh_iso05      pmh + 0.05 * iso_rank
  pmh_rand       pmh + 0.01 * U(0,1)                                 randomised tie-break (event-level noise)
  live           live-score proxy: band(tier, 0.55 P(M)+P(H))        what scripts/calibrate_deception.py reads from
  live_iso       live + 0.01 * iso_rank                              (tier = cost-matrix tier, rules, range guard,
  live_rand      live + 0.01 * U(0,1)                                 sustained Isolation-Forest flags; no roster context)
  iso            iso_rank alone                                      comparator

iso_rank = anomaly_unit(): piecewise-linear approximation of the event's rank among validation-period NORMAL events built
from the stored fpr thresholds (what the live system can compute), fixed before any calibration. Cells go to --work (scratch), never to data/ or models/.

    .venv/bin/python ml/experiments/gate_score_fix.py cells --sizes 120 300 --seeds 0 1 2 3
    .venv/bin/python ml/experiments/gate_score_fix.py report
"""
from __future__ import annotations

import argparse
import gc
import json
import math
import os
import sys
import tempfile
import time

import numpy as np
import pandas as pd

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(_HERE))
for p in (_HERE, os.path.join(_ROOT, "ml")):
    if p not in sys.path:
        sys.path.insert(0, p)
import gate_scaling as gs  # noqa: E402
from features import FEATURE_NAMES  # noqa: E402
from safe_deception import DeceptionGate, anomaly_unit, tiebreak_score  # noqa: E402

WORK = os.path.join(tempfile.gettempdir(), "sentihealth", "gatefix")
DAYS = 14
LM, MH = 0.45, 0.75                                  # config/thresholds.json
COST = np.array([[0, 1, 1], [3, 0, 2], [10, 4, 0]], float)      # models/decision_policy.json (snapshot)
RANGE = {"f5_ehr_reads": 10.0, "f1h_ehr_reads": 65.0, "f5_export_kb": 210.62490000000108, "f1h_export_kb": 1232.8980000000215}
CONTAINED = ("pmh", "pmh_iso", "pmh_iso05", "pmh_rand", "live", "live_iso", "live_rand", "iso")
ALPHAS = (0.01, 0.05)
ROLES = gs.STAFF_ROLES


def _band(tier: np.ndarray, base: np.ndarray) -> np.ndarray:
    lo = np.choose(tier, [0.01, LM + 0.01, MH + 0.01])
    hi = np.choose(tier, [LM - 0.01, MH - 0.02, 0.99])
    return lo + (hi - lo) * np.clip(base, 0.0, 1.0)


def sustained_flags(ent: np.ndarray, ts_min: np.ndarray, flag: np.ndarray, window_min: int = 15) -> np.ndarray:
    """Flagged events of the same entity in (t - window, t], including the event (rows sorted by entity, ts)."""
    key = ent.astype(np.int64) * 10**9 + ts_min.astype(np.int64)
    c = np.r_[0, np.cumsum(flag.astype(np.int64))]
    left = np.searchsorted(key, ent.astype(np.int64) * 10**9 + ts_min.astype(np.int64) - window_min, side="right")
    return c[np.arange(len(key)) + 1] - c[left]


def load_deployed(models_dir: str):
    """The deployed Random Forest and Isolation Forest from a read-only snapshot of models/ (signature checked)."""
    import model_integrity as mi
    mi.MODELS_DIR = models_dir
    rf = mi.verified_pickle_load(os.path.join(models_dir, "rf_calibrated.pkl"))["model"]
    isod = mi.verified_pickle_load(os.path.join(models_dir, "iforest.pkl"))
    return rf, isod["model"], isod["thresholds"]


def run_cell(size: int, seed: int, work: str, deployed: str | None = None) -> dict:
    """deployed=None: train detectors on the first half (the main experiment). deployed=<snapshot dir>: score ALL
    sessions with the deployed models (simulator seeds the models were not trained on) and split them at random
    into calibration and test halves: reproduces the deployed score's tie structure."""
    path = os.path.join(work, f"n{size}_s{seed}.pkl")
    if os.path.exists(path):
        return {"cached": True}
    from sklearn.calibration import CalibratedClassifierCV
    from sklearn.ensemble import IsolationForest, RandomForestClassifier
    from sklearn.frozen import FrozenEstimator
    t0 = time.time()
    F = gs.simulate_features(size, seed, DAYS)
    T = gs.session_table(F)
    sp = gs.split_sessions(T, F["ts"].min(), F["ts"].max(), seed)
    if deployed:
        rr = np.random.default_rng(seed + 3).random(len(T)) < 0.5
        sp = {"train": np.zeros(len(T), bool), "random_cal": rr, "random_test": ~rr, "temporal_cal": rr, "temporal_test": ~rr}
    train_s = sp["train"]
    sess = F["sess"].to_numpy()
    train_rows = train_s[sess]
    rng = np.random.default_rng(seed + 99)
    if deployed:
        cal, iso, thr_d = load_deployed(deployed)
        thr = thr_d['fpr_0p5pct']
    else:
        # training part: sessions -> fit (70 %) / validation (30 %) for the isotonic calibration, as train.py does by period
        tr_idx = np.flatnonzero(train_s)
        val_s = np.zeros(len(T), bool)
        val_s[rng.choice(tr_idx, size=int(0.3 * len(tr_idx)), replace=False)] = True
        fit_rows, val_rows = train_rows & ~val_s[sess], train_rows & val_s[sess]
        X_all = None
        fi = np.flatnonzero(fit_rows)
        if len(fi) > 250_000:
            fi = np.sort(rng.choice(fi, size=250_000, replace=False))
        vi = np.flatnonzero(val_rows)
        if len(vi) > 150_000:
            vi = np.sort(rng.choice(vi, size=150_000, replace=False))
        Xf, yf = F.iloc[fi][FEATURE_NAMES].to_numpy(np.float32), F["tier_label"].to_numpy()[fi].astype(int)
        Xv, yv = F.iloc[vi][FEATURE_NAMES].to_numpy(np.float32), F["tier_label"].to_numpy()[vi].astype(int)
        rf = RandomForestClassifier(n_estimators=300, min_samples_leaf=2, class_weight="balanced_subsample", random_state=seed, n_jobs=6)
        rf.fit(Xf, yf)
        cal = CalibratedClassifierCV(FrozenEstimator(rf), method="isotonic")
        cal.fit(Xv, yv)
        normal_f = F["attack_family"].to_numpy()[fi] == "normal"
        iso = IsolationForest(n_estimators=200, max_samples=min(8192, int(normal_f.sum())), random_state=seed, n_jobs=6)
        iso.fit(Xf[normal_f])
        normal_v = F["attack_family"].to_numpy()[vi] == "normal"
        iso_val = np.sort(-iso.score_samples(Xv[normal_v]))
        thr_d = {f"fpr_{int(q * 100)}pct": float(np.quantile(iso_val, 1 - q)) for q in (0.01, 0.05, 0.10)}
        thr_d["fpr_0p5pct"] = float(np.quantile(iso_val, 1 - 0.005))
        thr = thr_d["fpr_0p5pct"]
        del Xf, Xv
        gc.collect()
    # score every post-training event
    post = np.flatnonzero(~train_rows)
    n = len(F)
    pmh = np.full(n, np.nan, np.float32)
    base = np.full(n, np.nan, np.float32)
    mltier = np.zeros(n, np.int8)
    isor = np.full(n, np.nan, np.float32)
    flag = np.zeros(n, bool)
    for lo in range(0, len(post), 300_000):
        sl = post[lo:lo + 300_000]
        X = F.iloc[sl][FEATURE_NAMES].to_numpy(np.float32)
        p = cal.predict_proba(X)
        pmh[sl] = p[:, 1] + p[:, 2]
        base[sl] = 0.55 * p[:, 1] + p[:, 2]
        mltier[sl] = (p @ COST).argmin(axis=1)
        s = -iso.score_samples(X)
        isor[sl] = anomaly_unit(s, thr_d)
        flag[sl] = s >= thr
    # live tier proxy: cost-matrix tier, rule on failed logins, range guard, sustained Isolation-Forest flags
    fl = F["f5_login_failures"].to_numpy(np.float32)
    rule = np.where(fl > 15, 2, np.where((fl >= 4) & (fl <= 15), 1, 0))
    guard = np.zeros(n, bool)
    for k, lim in RANGE.items():
        guard |= F[k].to_numpy(np.float32) > 3.0 * lim
    tier = np.maximum(mltier, np.where(guard, 2, rule)).astype(int)
    ent = F["entity"].cat.codes.to_numpy()
    ts_min = (F["ts"].astype("int64").to_numpy() // 60_000_000_000)
    sus = sustained_flags(ent, ts_min, flag)
    t1 = tier.copy()
    t1[(sus >= 3) & (tier == 0)] = 1
    t2 = t1.copy()
    t2[(sus >= 5) & (t1 == 1) & (np.maximum(mltier, rule) >= 1)] = 2
    tier = t2
    b = np.clip(np.nan_to_num(base, nan=0.0), 0.01, 0.99)
    live = _band(tier, b).astype(np.float64)
    u = np.random.default_rng(seed + 7).random(n)
    ev = {"pmh": pmh.astype(np.float64), "pmh_iso": tiebreak_score(pmh, isor, 0.01), "pmh_iso05": tiebreak_score(pmh, isor, 0.05),
          "pmh_rand": pmh + 0.01 * u, "live": live, "live_iso": tiebreak_score(live, isor, 0.01), "live_rand": live + 0.01 * u,
          "iso": isor.astype(np.float64)}
    first = T["first_row"].to_numpy()
    out = T[["user", "role", "family", "attack", "group", "start"]].copy()
    for k, v in ev.items():
        v = np.where(np.isnan(pmh), np.nan, v)
        out["m_" + k] = np.fmax.reduceat(v, first)
    out["tiermax"] = np.maximum.reduceat(np.where(np.isnan(pmh), -1, tier), first)
    out["n_events"] = np.diff(np.r_[first, n])
    for k in ("random_cal", "random_test", "temporal_cal", "temporal_test"):
        out[k] = sp[k]
    out["seed"], out["size"] = seed, size
    out = out[~train_s].reset_index(drop=True)
    os.makedirs(work, exist_ok=True)
    out.to_pickle(path + ".tmp")
    os.replace(path + ".tmp", path)
    return {"rows": n, "sessions": int(len(out)), "seconds": round(time.time() - t0, 1)}


# --------------------------------------------------------------------------- evaluation
def thresholds(cal: pd.DataFrame, col: str, alpha: float, mode: str) -> dict:
    """tau per group for the noise level (alpha) and the full level (alpha/5), from DeceptionGate itself.
    mode 'shared': one pooled tau; 'role': per role, +inf when too small (old behaviour);
    'role_fb': per role when it has >= ceil(1/a) sessions at that level, else the pooled tau (new behaviour)."""
    gate = DeceptionGate(alpha_noise=alpha, alpha_full=alpha / 5)
    if mode == "shared":
        gate.fit(cal[col].to_numpy())
        return {g: {"noise": gate.tau_noise, "full": gate.tau_full} for g in T_GROUPS}
    gate.fit(cal[col].to_numpy(), cal.group.to_numpy(), pooled_fallback=(mode == "role_fb"))
    return {g: dict(zip(("noise", "full"), gate.thresholds(g))) for g in T_GROUPS}


T_GROUPS = set(ROLES) | {"unauthenticated"}


def evaluate_cell(D: pd.DataFrame, col: str, alpha: float, mode: str, proto: str, margin: float = 1.0, cal_filter: str = "all") -> pd.DataFrame:
    cal = D[D[proto + "_cal"] & ~D.attack]
    if cal_filter == "no_high":
        cal = cal[cal.tiermax < 2]
    th = thresholds(cal, col, alpha * margin, mode)
    ev = D[D[proto + "_test"]].copy()
    ev["tau_n"] = ev.group.map(lambda g: th[g]["noise"]).astype(float)
    ev["tau_f"] = ev.group.map(lambda g: th[g]["full"]).astype(float)
    ev["dn"] = ev[col] > ev.tau_n
    ev["df"] = ev[col] > ev.tau_f
    ev["n_cal_role"] = ev.group.map(cal.groupby("group").size()).fillna(0).astype(int)
    ev["role_on"] = np.isfinite(ev.tau_n)
    ev["role_own"] = ev.n_cal_role >= math.ceil(1 / (alpha * margin))
    return ev


def boot_rate(x: np.ndarray, cluster: np.ndarray, n_boot: int = 1000, seed: int = 0) -> list:
    """Rate with a user-cluster bootstrap 95 % interval (clusters = seed + user)."""
    if len(x) == 0:
        return [float("nan")] * 3 + [0]
    df = pd.DataFrame({"c": cluster, "x": x.astype(float)}).groupby("c")["x"].agg(["sum", "size"])
    k, n = df["sum"].to_numpy(), df["size"].to_numpy()
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(df), size=(n_boot, len(df)))
    bt = k[idx].sum(1) / n[idx].sum(1)
    return [float(k.sum() / n.sum()), float(np.quantile(bt, 0.025)), float(np.quantile(bt, 0.975)), int(n.sum())]


CONFIGS = [  # name, score column, mode, calibration filter
    ("before: pmh, shared", "m_pmh", "shared", "all"),
    ("before: pmh, per-role (inf if small)", "m_pmh", "role", "all"),
    ("after: pmh+iso, shared", "m_pmh_iso", "shared", "all"),
    ("after: pmh+iso, per-role + pooled fallback", "m_pmh_iso", "role_fb", "all"),
    ("after: pmh+iso(0.05), per-role + pooled fallback", "m_pmh_iso05", "role_fb", "all"),
    ("after: pmh+rand, per-role + pooled fallback", "m_pmh_rand", "role_fb", "all"),
    ("after: pmh+iso, per-role (inf if small)", "m_pmh_iso", "role", "all"),
    ("before: live, shared", "m_live", "shared", "all"),
    ("before: live, per-role (inf if small)", "m_live", "role", "all"),
    ("after: live+iso, shared", "m_live_iso", "shared", "all"),
    ("after: live+iso, per-role + pooled fallback", "m_live_iso", "role_fb", "all"),
    ("after: live+rand, per-role + pooled fallback", "m_live_rand", "role_fb", "all"),
    ("comparator: iso rank only, per-role + pooled fallback", "m_iso", "role_fb", "all"),
    ("live+iso, per-role + fallback, cal without High-tier sessions", "m_live_iso", "role_fb", "no_high"),
    ("live, shared, cal without High-tier sessions", "m_live", "shared", "no_high"),
]


def summarise(D: pd.DataFrame, name: str, col: str, mode: str, filt: str, alpha: float, proto: str, size: int | None, margin: float = 1.0) -> dict:
    parts = []
    for (sd, sz), d in D.groupby(["seed", "size"]):
        if size is not None and sz != size:
            continue
        e = evaluate_cell(d, col, alpha, mode, proto, margin, filt)
        e["cluster"] = e["seed"].astype(str) + "_" + e["size"].astype(str) + "_" + e["user"].astype(str)
        parts.append(e)
    E = pd.concat(parts)
    L, A = E[~E.attack], E[E.attack]
    out = {"config": name, "alpha": alpha, "protocol": proto, "size": size, "margin": margin,
           "n_legit": int(len(L)), "n_attack": int(len(A)), "cells": len(parts)}
    out["legit_noise"] = boot_rate(L.dn.to_numpy(), L.cluster.to_numpy())
    out["legit_full"] = boot_rate(L.df.to_numpy(), L.cluster.to_numpy())
    out["attack_noise"] = boot_rate(A.dn.to_numpy(), A.cluster.to_numpy())
    out["attack_full"] = boot_rate(A.df.to_numpy(), A.cluster.to_numpy())
    out["attack_noise_only"] = float((A.dn & ~A.df).mean()) if len(A) else float("nan")
    out["gate_off_share_noise"] = float((~L.role_on).mean())        # share of legit sessions in a group with tau = inf
    out["gate_off_share_full"] = float((~np.isfinite(L.tau_f)).mean())
    per = {}
    for g in sorted(set(L.group)):
        Lg = L[L.group == g]
        r = {"noise": boot_rate(Lg.dn.to_numpy(), Lg.cluster.to_numpy(), 500),
             "full": boot_rate(Lg.df.to_numpy(), Lg.cluster.to_numpy(), 500),
             "off_cells": float((~Lg.role_on).mean()), "fallback_cells": float((~Lg.role_own).mean()) if mode == "role_fb" else None,
             "attack_noise": float(A[A.group == g].dn.mean()) if (A.group == g).any() else None, "n": int(len(Lg))}
        per[g] = r
    out["per_role"] = per
    if mode == "role_fb":
        for tag, msk in (("fallback", ~L.role_own & (L.group != "unauthenticated")), ("own", L.role_own & (L.group != "unauthenticated"))):
            Lm = L[msk]
            out[f"legit_noise_{tag}_roles"] = boot_rate(Lm.dn.to_numpy(), Lm.cluster.to_numpy(), 500) if len(Lm) else None
    # distinct values: share of calibration-eligible legitimate maxima at the modal value (tie share)
    Lc = D[(~D.attack) & D[proto + "_cal"]]
    vals = Lc[col].to_numpy()
    out["tie_share_mode"] = float(pd.Series(vals).value_counts(normalize=True).iloc[0])
    out["n_distinct_legit_max"] = int(pd.Series(vals).nunique())
    return out


def load(work: str) -> pd.DataFrame:
    return pd.concat([pd.read_pickle(os.path.join(work, f)) for f in sorted(os.listdir(work)) if f.endswith(".pkl")], ignore_index=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["cells", "report"])
    ap.add_argument("--sizes", type=int, nargs="*", default=[120, 300, 600])
    ap.add_argument("--seeds", type=int, nargs="*", default=[0, 1, 2, 3])
    ap.add_argument("--work", default=WORK)
    ap.add_argument("--protos", nargs="*", default=["random", "temporal"])
    ap.add_argument("--deployed", default=None, help="snapshot dir of the deployed models: score with them instead of training")
    a = ap.parse_args()
    if a.mode == "cells":
        for seed in a.seeds:
            for size in a.sizes:
                print(size, seed, run_cell(size, seed, a.work, a.deployed), flush=True)
    else:
        D = load(a.work)
        rows = []
        for proto in a.protos:
            for alpha in ALPHAS:
                for name, col, mode, filt in CONFIGS:
                    for size in (None, 120, 300, 600):
                        rows.append(summarise(D, name, col, mode, filt, alpha, proto, size))
                        print(proto, alpha, name, size, round(rows[-1]["legit_noise"][0], 4), flush=True)
        os.makedirs(os.path.join(a.work, "out"), exist_ok=True)
        with open(os.path.join(a.work, "out", "summary.json"), "w") as f:
            json.dump(rows, f)


if __name__ == "__main__":
    main()
