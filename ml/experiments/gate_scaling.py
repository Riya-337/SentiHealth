"""
gate_scaling.py — how does the per-role conformal deception gate behave as the population grows?

The per-role (Mondrian) gate needs about 1/alpha = 100 legitimate calibration sessions per role to give a
finite threshold at alpha = 1 %. The other experiments use 120 simulated users (about 24 per role), so the
guarantee was never exercised at the size where it should hold. This one simulates populations of
120 / 300 / 600 / 1200 users with the number of days (and so of calibration days) held fixed, trains its own
detectors as ml/experiments/deception_guarantee.py does, and measures per size, seed, detector, protocol and alpha:

  * legitimate sessions ever deceived, overall and per role, against alpha (Clopper-Pearson CI over pooled
    sessions, and a user-cluster bootstrap CI that respects that sessions of one user are dependent);
  * per-role calibration set sizes, and what the gate does when a role is too small (see DeceptionGate.fit /
    conformal_threshold: tau = +inf, i.e. deception is switched OFF for that role; there is no fallback to the
    pooled threshold, except for the non-clinical group "unauthenticated");
  * attack sessions deceived and time to deception (minutes from the session's first attack record to the
    first event whose running-maximum score exceeds the threshold), also split by whether the attacker's
    role group is enabled;
  * realised rate by size of the role's calibration set (where does the guarantee start to hold).

Protocols (as in deception_guarantee.py): detectors train on sessions starting in the first half of the period;
the remaining sessions are split into calibration and evaluation either at random ("random": exchangeable, what
the theory assumes) or by time ("temporal": earlier half calibrates, later half evaluates, as a deployment would).

Memory: events are collected in compact chunks (not as 3 million dicts), features are computed per user shard
and stored as float32, and only post-training rows are scored.

    .venv/bin/python ml/experiments/gate_scaling.py run --sizes 120 300 --seeds 6      # simulate + measure, cached per cell
    .venv/bin/python ml/experiments/gate_scaling.py report                             # aggregate -> evaluation/GATE_SCALING.md, gate_scaling.json
Cells are written to --work (default <system temp dir>/sentihealth/gate), never to data/ or models/.
"""
from __future__ import annotations

import argparse
import gc
import json
import os
import sys
import tempfile
import time
from datetime import datetime, timezone

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier

_HERE = os.path.dirname(os.path.abspath(__file__))
_ML = os.path.dirname(_HERE)
_ROOT = os.path.dirname(_ML)
for p in (_ML, _ROOT):
    if p not in sys.path:
        sys.path.insert(0, p)
import simulate_events as sim  # noqa: E402
from features import FEATURE_NAMES, build_feature_table  # noqa: E402
from safe_deception import DeceptionGate, clopper_pearson  # noqa: E402

ALPHAS = [0.01, 0.05]
SIZES = [120, 300, 600, 1200]
STAFF_ROLES = ["nurse", "doctor", "admin", "billing", "it_staff"]
DAYS = 14
TRAIN_CAP = 300_000                 # rows used to fit each detector (same cap at every size)
WORK = os.path.join(tempfile.gettempdir(), "sentihealth", "gate")
OUT_DIR = os.path.join(_ROOT, "evaluation")
N_CAL_BUCKETS = [(0, 19), (20, 49), (50, 98), (99, 149), (150, 249), (250, 499), (500, 10**9)]


# --------------------------------------------------------------------------- compact simulation
class ChunkBuf:
    """Stands in for Simulator.records: collects dicts, folding every CHUNK of them into a compact frame."""
    CHUNK = 150_000

    def __init__(self):
        self.buf: list[dict] = []
        self.parts: list[pd.DataFrame] = []

    def append(self, rec: dict) -> None:
        self.buf.append(rec)
        if len(self.buf) >= self.CHUNK:
            self._fold()

    def _fold(self) -> None:
        if not self.buf:
            return
        d = pd.DataFrame(self.buf)
        self.buf = []
        d["ts"] = pd.to_datetime(d["ts"], utc=True)
        d["shift"] = d["shift"].map(lambda s: None if s is None else f"{s[0]},{s[1]}")
        for c in ("user_id", "role", "ip", "attack_family", "campaign_id", "shift"):
            d[c] = d[c].astype("category")
        for c in ("logins", "login_failures", "ehr_reads", "requests", "distinct_endpoints", "internal_hosts", "mem_spike"):
            d[c] = d[c].astype(np.int32)
        d["export_kb"] = d["export_kb"].astype(np.float32)
        d["cpu_usage"] = d["cpu_usage"].astype(np.float32)
        d["tier_label"] = d["tier_label"].astype(np.int8)
        self.parts.append(d)

    def frame(self) -> pd.DataFrame:
        self._fold()
        parts, self.parts = self.parts, []
        out = pd.DataFrame()
        for c in parts[0].columns:
            col = parts[0][c]
            if isinstance(col.dtype, pd.CategoricalDtype):
                u = pd.api.types.union_categoricals([p[c] for p in parts], sort_categories=True)
                out[c] = pd.Series(u, copy=False)
            else:
                out[c] = np.concatenate([p[c].to_numpy() for p in parts])
        return out


def simulate_features(size: int, seed: int, days: int) -> pd.DataFrame:
    """Same pipeline as deception_guarantee.make_dataset (simulate, sort as Simulator.run does, window features,
    sessionize by entity with a 30-minute gap) but chunked. Returns a slim, session-ordered frame."""
    s = sim.Simulator(days, size, seed)
    buf = ChunkBuf()
    s.records = buf
    s.normal_traffic()
    s.attacks()
    df = buf.frame()
    del s, buf
    gc.collect()
    df = df.sort_values(["ts", "user_id", "ip"], kind="stable").reset_index(drop=True)   # = Simulator.run's order
    n_shards = max(1, int(np.ceil(len(df) / 450_000)))
    uid = df["user_id"].cat.codes.to_numpy()
    shard = uid % n_shards
    keep = ["entity", "ts", "role", "user_id", "is_attack", "attack_family", "tier_label"]
    outs = []
    for k in range(n_shards):
        sub = df[shard == k].copy()
        for c in sub.columns:
            if isinstance(sub[c].dtype, pd.CategoricalDtype):
                sub[c] = sub[c].astype(object)
        F = build_feature_table(sub)
        slim = F[keep].copy()
        for c in ("entity", "role", "user_id", "attack_family"):
            slim[c] = slim[c].astype("category")
        for n in FEATURE_NAMES:
            slim[n] = F[n].to_numpy(np.float32)
        outs.append(slim)
        del sub, F
        gc.collect()
    del df
    parts = outs
    F = pd.DataFrame()
    for c in parts[0].columns:
        col = parts[0][c]
        if isinstance(col.dtype, pd.CategoricalDtype):
            F[c] = pd.Series(pd.api.types.union_categoricals([p[c] for p in parts], sort_categories=True), copy=False)
        else:
            F[c] = np.concatenate([p[c].to_numpy() for p in parts])
    del outs, parts
    gc.collect()
    F = F.sort_values(["entity", "ts"], kind="stable").reset_index(drop=True)
    ent = F["entity"].cat.codes.to_numpy()
    new = np.r_[True, ent[1:] != ent[:-1]] | np.r_[False, (F["ts"].diff() > pd.Timedelta(minutes=30)).to_numpy()[1:]]
    F["sess"] = np.cumsum(new).astype(np.int64) - 1
    return F


# --------------------------------------------------------------------------- one cell (size x seed)
def session_table(F: pd.DataFrame) -> pd.DataFrame:
    """One row per session (F is ordered so sessions are contiguous)."""
    s = F["sess"].to_numpy()
    first = np.r_[0, np.flatnonzero(s[1:] != s[:-1]) + 1]
    ts = F["ts"]
    atk = F["is_attack"].to_numpy(bool)
    T = pd.DataFrame({
        "start": ts.iloc[first].to_numpy(),
        "user": F["user_id"].iloc[first].astype(str).to_numpy(),
        "role": F["role"].iloc[first].astype(str).to_numpy(),
        "family": F["attack_family"].iloc[first].astype(str).to_numpy(),
        "first_row": first,
    })
    T["attack"] = np.maximum.reduceat(atk.astype(np.int8), first).astype(bool)
    T["group"] = np.where(T["role"].isin(STAFF_ROLES), T["role"], "unauthenticated")
    # family of an attack session = family of its first attack row; time of its first attack record
    arows = np.flatnonzero(atk)
    fam = pd.Series(F["attack_family"].iloc[arows].astype(str).to_numpy(), index=s[arows]).groupby(level=0).first()
    t_atk = pd.Series(ts.iloc[arows].to_numpy(), index=s[arows]).groupby(level=0).min()
    T["family"] = fam.reindex(T.index).fillna("normal").to_numpy()
    T["t_attack"] = t_atk.reindex(T.index).to_numpy()
    return T


def split_sessions(T: pd.DataFrame, t_min, t_max, seed: int) -> dict[str, np.ndarray]:
    """Whole sessions by start time: first half of the period trains. The rest: random 50/50 (calibration / test),
    or time-ordered (earlier half calibrates), as in deception_guarantee.split / temporal_split_post."""
    cut = t_min + (t_max - t_min) * 0.5
    start = T["start"]
    train = (start < cut).to_numpy()
    post_ids = np.flatnonzero(~train)
    rng = np.random.default_rng(seed + 17)
    cal_r = set(rng.choice(post_ids, size=len(post_ids) // 2, replace=False).tolist())
    in_cal = np.zeros(len(T), bool)
    in_cal[list(cal_r)] = True
    mid = start[~train].quantile(0.5)
    early = (start < mid).to_numpy() & ~train
    return {"train": train,
            "random_cal": ~train & in_cal, "random_test": ~train & ~in_cal,
            "temporal_cal": early, "temporal_test": ~train & ~early}


def train_detectors(F: pd.DataFrame, train_rows: np.ndarray, seed: int):
    rng = np.random.default_rng(seed + 5)
    idx = np.flatnonzero(train_rows)
    if len(idx) > TRAIN_CAP:
        idx = np.sort(rng.choice(idx, size=TRAIN_CAP, replace=False))
    X = F.iloc[idx][FEATURE_NAMES].to_numpy(np.float32)
    y = F["tier_label"].to_numpy()[idx].astype(int)
    xgb = XGBClassifier(objective="multi:softprob", num_class=3, n_estimators=300, learning_rate=0.08, max_depth=6, subsample=0.8,
                        colsample_bytree=0.8, tree_method="hist", random_state=seed, n_jobs=4)
    xgb.fit(X, y, sample_weight=compute_sample_weight("balanced", y))
    normal = F["attack_family"].to_numpy()[idx] == "normal"
    iso = IsolationForest(n_estimators=200, max_samples=min(8192, int(normal.sum())), random_state=seed, n_jobs=4)
    iso.fit(X[normal])
    return xgb, iso


def score_rows(F: pd.DataFrame, rows: np.ndarray, xgb, iso) -> dict[str, np.ndarray]:
    out = {"xgb": np.full(len(F), np.nan, np.float32), "iforest": np.full(len(F), np.nan, np.float32)}
    idx = np.flatnonzero(rows)
    for lo in range(0, len(idx), 400_000):
        sl = idx[lo:lo + 400_000]
        X = F.iloc[sl][FEATURE_NAMES].to_numpy(np.float32)
        p = xgb.predict_proba(X)
        out["xgb"][sl] = p[:, 1] + p[:, 2]
        out["iforest"][sl] = -iso.score_samples(X)
    return out


def measure(F: pd.DataFrame, T: pd.DataFrame, sp: dict, sc: dict[str, np.ndarray]) -> dict:
    sess = F["sess"].to_numpy()
    first = T["first_row"].to_numpy()
    ts = F["ts"].to_numpy()
    res: dict = {}
    for proto in ("random", "temporal"):
        cal_m, test_m = sp[f"{proto}_cal"], sp[f"{proto}_test"]
        legit_cal = cal_m & ~T["attack"].to_numpy()
        legit_test = test_m & ~T["attack"].to_numpy()
        att_test = test_m & T["attack"].to_numpy()
        pb = {"n_cal_legit": T[legit_cal].groupby("group").size().to_dict(),
              "n_cal_attack": int((cal_m & T["attack"].to_numpy()).sum()),
              "n_test_legit": T[legit_test].groupby("group").size().to_dict(),
              "n_test_attack": int(att_test.sum()), "n_cal_users": T[legit_cal].groupby("group")["user"].nunique().to_dict()}
        arow = np.flatnonzero(np.isin(sess, np.flatnonzero(att_test)))      # rows of test attack sessions
        for det, score in sc.items():
            m = np.fmax.reduceat(score, first)             # whole-session maxima (NaN for sessions never scored)
            for alpha in ALPHAS:
                gate = DeceptionGate(alpha_noise=alpha, alpha_full=alpha / 5).fit(m[legit_cal], T["group"].to_numpy()[legit_cal])
                th = {g: gate.thresholds(g) for g in np.unique(T["group"].to_numpy())}
                tau_n = T["group"].map(lambda g: th[g][0]).to_numpy(float)
                tau_f = T["group"].map(lambda g: th[g][1]).to_numpy(float)
                dec_n, dec_f = m > tau_n, m > tau_f
                lt = T[legit_test].assign(dn=dec_n[legit_test], df_=dec_f[legit_test])
                per_user = {g: [[int(v.dn.sum()), int(len(v))] for _, v in grp.groupby("user")] for g, grp in lt.groupby("group")}
                # attack sessions: deceived?, time to deception (min from first attack record), family, group
                a_rows = []
                if len(arow):
                    a = pd.DataFrame({"sess": sess[arow], "ts": ts[arow], "score": score[arow]})
                    # session -> tau (sessions are contiguous in F and T is indexed by session id)
                    a["tau"] = tau_n[a["sess"].to_numpy()]
                    a["run"] = a.groupby("sess")["score"].cummax()
                    hit = a[a["run"] > a["tau"]].groupby("sess")["ts"].min()
                    for sid in np.flatnonzero(att_test):
                        t_hit = hit.get(sid)
                        ttd = None if t_hit is None else float((t_hit - T["t_attack"].iat[sid]) / np.timedelta64(1, "m"))
                        a_rows.append([T["group"].iat[sid], T["family"].iat[sid], bool(dec_n[sid]), ttd])
                res_a = {"legit_per_user": per_user,
                         "tau_finite": {g: bool(np.isfinite(v[0])) for g, v in th.items()},
                         "legit_full": [int(lt.df_.sum()), int(len(lt))],
                         "attack": a_rows,
                         "attack_full_deceived": int(dec_f[att_test].sum())}
                pb.setdefault(det, {})[str(alpha)] = res_a
        res[proto] = pb
    return res


def run_cell(size: int, seed: int, days: int, work: str) -> dict:
    path = os.path.join(work, "cells", f"n{size}_seed{seed}.json")
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    t0 = time.time()
    F = simulate_features(size, seed, days)
    t_sim = time.time() - t0
    T = session_table(F)
    sp = split_sessions(T, F["ts"].min(), F["ts"].max(), seed)
    train_rows = sp["train"][F["sess"].to_numpy()]
    xgb, iso = train_detectors(F, train_rows, seed)
    sc = score_rows(F, ~train_rows, xgb, iso)
    out = {"size": size, "seed": seed, "days": days, "rows": int(len(F)), "sessions": int(len(T)),
           "attack_sessions": int(T["attack"].sum()), "users_in_data": int(T.loc[~T.attack, "user"].nunique()),
           "role_users": T.loc[~T.attack].groupby("role")["user"].nunique().to_dict(),
           "train_rows": int(train_rows.sum()), "protocols": measure(F, T, sp, sc)}
    out["seconds"] = round(time.time() - t0, 1)
    out["sim_seconds"] = round(t_sim, 1)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w") as f:
        json.dump(out, f)
    os.replace(path + ".tmp", path)
    return out


# --------------------------------------------------------------------------- aggregation
def _pct(x) -> str:
    return "n/a" if x is None or (isinstance(x, float) and np.isnan(x)) else f"{100 * x:.2f} %"


def boot_rate(pairs: np.ndarray, n_boot: int = 1000, seed: int = 0) -> tuple[float, float, float]:
    """Rate = sum k / sum n with users (rows of pairs = [k, n]) resampled; 95 % percentile interval."""
    if len(pairs) == 0 or pairs[:, 1].sum() == 0:
        return float("nan"), float("nan"), float("nan")
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(pairs), size=(n_boot, len(pairs)))
    b = pairs[idx, 0].sum(1) / np.maximum(pairs[idx, 1].sum(1), 1)
    return float(pairs[:, 0].sum() / pairs[:, 1].sum()), float(np.quantile(b, 0.025)), float(np.quantile(b, 0.975))


def _stat(pairs: np.ndarray, alpha: float) -> dict:
    k, n = (int(pairs[:, 0].sum()), int(pairs[:, 1].sum())) if len(pairs) else (0, 0)
    cp = clopper_pearson(k, n) if n else (float("nan"), float("nan"))
    r, lo, hi = boot_rate(pairs)
    return {"n": n, "k": k, "users": int(len(pairs)), "rate": r, "cp": [cp[0], cp[1]], "ci": [lo, hi],
            "above_alpha": bool(n and lo > alpha), "ci_covers_alpha_or_below": bool(n and lo <= alpha)}


def aggregate(cells: list[dict]) -> dict:
    out: dict = {"sizes": {}}
    sizes = sorted({c["size"] for c in cells})
    buckets: dict = {}
    for size in sizes:
        cs = [c for c in cells if c["size"] == size]
        sz: dict = {"seeds": sorted(c["seed"] for c in cs), "rows_mean": float(np.mean([c["rows"] for c in cs])),
                    "role_users_mean": {r: float(np.mean([c["role_users"].get(r, 0) for c in cs])) for r in STAFF_ROLES},
                    "attack_sessions_mean": float(np.mean([c["attack_sessions"] for c in cs])), "protocols": {}}
        for proto in ("random", "temporal"):
            pz: dict = {"n_cal_legit": {}, "n_test_legit": {}, "det": {}}
            for g in STAFF_ROLES:
                v = [c["protocols"][proto]["n_cal_legit"].get(g, 0) for c in cs]
                pz["n_cal_legit"][g] = {"mean": float(np.mean(v)), "min": int(min(v)), "max": int(max(v)), "per_seed": v}
                pz["n_test_legit"][g] = float(np.mean([c["protocols"][proto]["n_test_legit"].get(g, 0) for c in cs]))
            pz["n_cal_attack_mean"] = float(np.mean([c["protocols"][proto]["n_cal_attack"] for c in cs]))
            for det in ("xgb", "iforest"):
                dz: dict = {}
                for alpha in ALPHAS:
                    a = str(alpha)
                    allp, roles, role_cells = [], {g: [] for g in STAFF_ROLES}, {g: [] for g in STAFF_ROLES}
                    for c in cs:
                        pb = c["protocols"][proto]
                        r = pb[det][a]
                        per_seed_rate = []
                        for g in STAFF_ROLES:
                            pairs = np.array(r["legit_per_user"].get(g, []), dtype=float).reshape(-1, 2)
                            roles[g].append(pairs)
                            allp.append(pairs)
                            n_cal = pb["n_cal_legit"].get(g, 0)
                            finite = r["tau_finite"].get(g, False)
                            role_cells[g].append({"seed": c["seed"], "n_cal": n_cal, "finite": finite, "k": int(pairs[:, 0].sum()),
                                                  "n": int(pairs[:, 1].sum())})
                            nb = next(i for i, (lo, hi) in enumerate(N_CAL_BUCKETS) if lo <= n_cal <= hi)
                            buckets.setdefault((proto, det, a), {}).setdefault(nb, {"pairs": [], "cells": []})
                            buckets[(proto, det, a)][nb]["pairs"].append(pairs)
                            buckets[(proto, det, a)][nb]["cells"].append({"size": size, "seed": c["seed"], "role": g, "n_cal": n_cal,
                                                                         "k": int(pairs[:, 0].sum()), "n": int(pairs[:, 1].sum()), "finite": finite})
                    allarr = np.concatenate(allp) if allp else np.zeros((0, 2))
                    # per-seed overall rates (seed = independent dataset)
                    seed_rates = []
                    for i, c in enumerate(cs):
                        k = sum(x["k"] for g in STAFF_ROLES for x in role_cells[g] if x["seed"] == c["seed"])
                        n = sum(x["n"] for g in STAFF_ROLES for x in role_cells[g] if x["seed"] == c["seed"])
                        if n:
                            seed_rates.append(k / n)
                    sr = np.array(seed_rates)
                    t = {1: 12.7, 2: 4.30, 3: 3.18, 4: 2.78, 5: 2.57, 6: 2.45, 7: 2.36, 8: 2.31, 9: 2.26, 10: 2.23}.get(len(sr) - 1, 1.96)
                    seed_ci = [float(sr.mean() - t * sr.std(ddof=1) / np.sqrt(len(sr))), float(sr.mean() + t * sr.std(ddof=1) / np.sqrt(len(sr)))] if len(sr) > 1 else [None, None]
                    # attack
                    att = [x for c in cs for x in c["protocols"][proto][det][a]["attack"]]
                    n_att = len(att)
                    k_att = sum(1 for x in att if x[2])
                    ttd = np.array([x[3] for x in att if x[3] is not None], dtype=float)
                    enabled_groups = {(c["seed"], g): c["protocols"][proto][det][a]["tau_finite"].get(g, False) for c in cs for g in STAFF_ROLES + ["unauthenticated"]}
                    # group-level split: attacks in a staff role whose gate was disabled in that seed
                    att_by = {"enabled_role": [0, 0], "disabled_role": [0, 0], "unauthenticated": [0, 0]}
                    for c in cs:
                        for x in c["protocols"][proto][det][a]["attack"]:
                            if x[0] == "unauthenticated":
                                key = "unauthenticated"
                            else:
                                key = "enabled_role" if c["protocols"][proto][det][a]["tau_finite"].get(x[0], False) else "disabled_role"
                            att_by[key][1] += 1
                            att_by[key][0] += int(x[2])
                    rng = np.random.default_rng(1)
                    if len(att):
                        bi = rng.integers(0, n_att, size=(1000, n_att))
                        dv = np.array([1.0 if x[2] else 0.0 for x in att])
                        bd = dv[bi].mean(1)
                        att_ci = [float(np.quantile(bd, 0.025)), float(np.quantile(bd, 0.975))]
                    else:
                        att_ci = [None, None]
                    if len(ttd):
                        bi = rng.integers(0, len(ttd), size=(1000, len(ttd)))
                        bm = np.median(ttd[bi], axis=1)
                        ttd_s = {"n": int(len(ttd)), "median": float(np.median(ttd)), "median_ci": [float(np.quantile(bm, .025)), float(np.quantile(bm, .975))],
                                 "mean": float(ttd.mean()), "p90": float(np.quantile(ttd, .9)), "share_at_or_before_first_attack_record": float((ttd <= 0).mean())}
                    else:
                        ttd_s = {"n": 0}
                    fam: dict = {}
                    for x in att:
                        f = fam.setdefault(x[1], [0, 0])
                        f[1] += 1
                        f[0] += int(x[2])
                    full = [sum(c["protocols"][proto][det][a]["legit_full"][0] for c in cs), sum(c["protocols"][proto][det][a]["legit_full"][1] for c in cs)]
                    att_full = sum(c["protocols"][proto][det][a]["attack_full_deceived"] for c in cs)
                    dz[a] = {
                        "overall": _stat(allarr, alpha) | {"per_seed_rates": seed_rates, "seed_mean": float(sr.mean()) if len(sr) else None, "seed_t_ci": seed_ci},
                        "legit_full_level_alpha_full": {"alpha_full": alpha / 5, "k": full[0], "n": full[1], "rate": full[0] / max(full[1], 1),
                                                        "cp": list(clopper_pearson(full[0], full[1]))},
                        "per_role": {g: _stat(np.concatenate(roles[g]), alpha) | {
                            "cal_n_mean": pz["n_cal_legit"][g]["mean"], "cal_n_min": pz["n_cal_legit"][g]["min"],
                            "seeds_disabled": int(sum(not x["finite"] for x in role_cells[g])), "seeds": len(role_cells[g]),
                            "per_seed_rate": [x["k"] / x["n"] if x["n"] else None for x in role_cells[g]]} for g in STAFF_ROLES},
                        "attack": {"sessions": n_att, "deceived": k_att, "rate": k_att / n_att if n_att else None, "ci": att_ci,
                                   "cp": list(clopper_pearson(k_att, n_att)) if n_att else None,
                                   "by_gate_state": {k: {"deceived": v[0], "sessions": v[1], "rate": v[0] / v[1] if v[1] else None} for k, v in att_by.items()},
                                   "per_family": {k: {"deceived": v[0], "sessions": v[1], "rate": v[0] / v[1]} for k, v in sorted(fam.items())},
                                   "full_decoy_rate": att_full / n_att if n_att else None, "time_to_deception_min": ttd_s},
                    }
                    worst = max(((g, dz[a]["per_role"][g]) for g in STAFF_ROLES if dz[a]["per_role"][g]["n"]), key=lambda x: x[1]["rate"], default=(None, None))
                    dz[a]["worst_role"] = {"role": worst[0], "rate": worst[1]["rate"] if worst[1] else None}
                    dz[a]["roles_above_alpha"] = [g for g in STAFF_ROLES if dz[a]["per_role"][g].get("above_alpha")]
                pz["det"][det] = dz
            sz["protocols"][proto] = pz
        out["sizes"][str(size)] = sz
    out["by_cal_size"] = {}
    for (proto, det, a), bk in buckets.items():
        rows = []
        for nb in sorted(bk):
            lo, hi = N_CAL_BUCKETS[nb]
            pairs = np.concatenate(bk[nb]["pairs"])
            cells = bk[nb]["cells"]
            st = _stat(pairs, float(a))
            realised = [x["k"] / x["n"] for x in cells if x["n"] >= 20 and x["finite"]]
            ncell = len([x for x in cells])
            rows.append({"n_cal_lo": lo, "n_cal_hi": None if hi > 10**8 else hi, "role_cells": ncell, "cells_disabled": int(sum(not x["finite"] for x in cells)),
                         "legit_test_sessions": st["n"], "deceived": st["k"], "rate": st["rate"], "ci": st["ci"], "cp": st["cp"],
                         "share_cells_above_alpha": float(np.mean([r > float(a) for r in realised])) if realised else None,
                         "share_cells_above_2alpha": float(np.mean([r > 2 * float(a) for r in realised])) if realised else None,
                         "above_alpha_significant": st["above_alpha"], "sizes": sorted({x["size"] for x in cells})})
        out["by_cal_size"][f"{proto}|{det}|{a}"] = rows
    return out


# --------------------------------------------------------------------------- report
def _row_fmt(x) -> str:
    return f"{_pct(x['rate'])} [{_pct(x['ci'][0])}, {_pct(x['ci'][1])}]"


def write_report(agg: dict, args, cells: list[dict]) -> None:
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(os.path.join(OUT_DIR, "gate_scaling.json"), "w") as f:
        json.dump({"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "days": args_days(cells), "alphas": ALPHAS,
                   "cells": [{k: c[k] for k in ("size", "seed", "rows", "sessions", "attack_sessions", "users_in_data", "role_users", "train_rows", "seconds")} for c in cells],
                   "summary": agg}, f, indent=2, default=float)
    sizes = sorted(agg["sizes"], key=int)
    nseeds = {s: len(agg["sizes"][s]["seeds"]) for s in sizes}
    md = ["# Gate scaling: does the per-role deception guarantee hold as the population grows?", "",
          f"Generated {datetime.now(timezone.utc).isoformat(timespec='seconds')} by `ml/experiments/gate_scaling.py`. **Synthetic data** (ml/simulate_events.py). "
          f"Populations {', '.join(sizes)} users, {args_days(cells)} days each (so the post-training period, and the calibration share of it, is the same number of days at every size), "
          f"seeds per size: {', '.join(f'{s}: {nseeds[s]}' for s in sizes)}. Detectors (XGBoost, Isolation Forest) train on sessions starting in the first half; the rest is split "
          "50/50 into calibration and evaluation sessions. A session is *ever deceived* if its running-maximum score exceeded its threshold at some event. Gate: `DeceptionGate`, "
          "noise level alpha, full-decoy level alpha/5; roles = nurse, doctor, admin, billing, it_staff (attack sessions without a staff role fall in the group *unauthenticated*, "
          "which uses the pooled threshold).", "",
          "Intervals: the bracketed 95 % interval is a **user-cluster bootstrap** (users resampled, because sessions of one user are dependent; for a rate pooled over seeds the "
          "cluster is a user within a seed). It is the one to rely on. 'Roles above alpha' means a role whose bootstrap interval lies entirely above alpha (no multiplicity correction; "
          "with 5 roles x several seeds a few chance exceedances are expected at 95 %).", ""]
    # ---- what the code does for small roles
    md += ["## What the per-role gate does when a role is too small", "",
           "Read from `ml/safe_deception.py`, not assumed. `DeceptionGate.fit` computes one threshold per role with `conformal_threshold`, which returns **+infinity when "
           "ceil((n+1)(1-alpha)) > n**, i.e. when n < ceil(1/alpha) - 1 (n < 99 at alpha = 1 %, n < 19 at alpha = 5 %). `thresholds()` then returns that infinity for the role. "
           "There is **no fallback to the pooled gate** for a small staff role: the role is simply never deceived (neither legitimate users nor attackers using that role), and a staff "
           "role absent from calibration is likewise never deceived. Only the non-clinical group `unauthenticated` uses the pooled threshold. So at small sizes the per-role guarantee holds "
           "*vacuously* (0 % deception) and the cost shows up as lost attack detection, not as violations. The tables below separate the two.", ""]
    # ---- calibration sizes
    md += ["## Per-role calibration set sizes (legitimate sessions, random split)", "",
           "Mean over seeds (min-max). Staff users per role are the mean number of legitimate users with at least one session.", "",
           "| users | " + " | ".join(STAFF_ROLES) + " |", "|---|" + "---|" * len(STAFF_ROLES)]
    for s in sizes:
        z = agg["sizes"][s]["protocols"]["random"]["n_cal_legit"]
        u = agg["sizes"][s]["role_users_mean"]
        md.append(f"| {s} | " + " | ".join(f"{z[g]['mean']:.0f} ({z[g]['min']}-{z[g]['max']}); {u[g]:.0f} users" for g in STAFF_ROLES) + " |")
    md += ["", "Temporal split (earlier half of the post-training sessions calibrates):", "",
           "| users | " + " | ".join(STAFF_ROLES) + " |", "|---|" + "---|" * len(STAFF_ROLES)]
    for s in sizes:
        z = agg["sizes"][s]["protocols"]["temporal"]["n_cal_legit"]
        md.append(f"| {s} | " + " | ".join(f"{z[g]['mean']:.0f} ({z[g]['min']}-{z[g]['max']})" for g in STAFF_ROLES) + " |")
    md.append("")
    # ---- main tables
    for proto, title in (("random", "Random split (exchangeable setting assumed by the theory)"), ("temporal", "Time-ordered calibration (deployment-like; not exchangeable)")):
        md += [f"## Legitimate sessions deceived vs alpha: {title}", ""]
        for det in ("xgb", "iforest"):
            md += [f"**Detector: {det}**", "",
                   "| alpha | users | legit sessions evaluated | overall rate [95 % user-cluster CI] | pooled Clopper-Pearson (sessions as independent) | seed-mean rate [t CI over seeds] | worst role (rate) | roles above alpha | roles disabled (role-seeds) |",
                   "|---|---|---|---|---|---|---|---|---|"]
            for a in map(str, ALPHAS):
                for s in sizes:
                    d = agg["sizes"][s]["protocols"][proto]["det"][det][a]
                    o = d["overall"]
                    dis = sum(v["seeds_disabled"] for v in d["per_role"].values())
                    tot = sum(v["seeds"] for v in d["per_role"].values())
                    sm = "n/a" if o["seed_mean"] is None else f"{_pct(o['seed_mean'])} [{_pct(o['seed_t_ci'][0])}, {_pct(o['seed_t_ci'][1])}]"
                    md.append(f"| {float(a):.0%} | {s} | {o['n']} | {_row_fmt(o)} | [{_pct(o['cp'][0])}, {_pct(o['cp'][1])}] | {sm} | "
                              f"{d['worst_role']['role']} ({_pct(d['worst_role']['rate'])}) | {', '.join(d['roles_above_alpha']) or 'none'} | {dis} / {tot} |")
            md.append("")
        for det in ("xgb",):
            md += [f"**Per role, detector {det}** (rate [95 % user-cluster CI]; calibration sessions mean; role-seeds with the role disabled)", ""]
            for a in map(str, ALPHAS):
                md += [f"alpha = {float(a):.0%}", "", "| users | " + " | ".join(STAFF_ROLES) + " |", "|---|" + "---|" * len(STAFF_ROLES)]
                for s in sizes:
                    d = agg["sizes"][s]["protocols"][proto]["det"][det][a]["per_role"]
                    cells = []
                    for g in STAFF_ROLES:
                        v = d[g]
                        flag = " **ABOVE**" if v["above_alpha"] else ""
                        cells.append(f"{_row_fmt(v)}{flag}; n_cal {v['cal_n_mean']:.0f}; off {v['seeds_disabled']}/{v['seeds']}")
                    md.append(f"| {s} | " + " | ".join(cells) + " |")
                md.append("")
    # ---- by calibration size
    md += ["## Where the guarantee starts to hold: realised rate by the role's calibration set size", "",
           "Every (size, seed, role) cell is binned by its number of legitimate calibration sessions. The rate is legitimate evaluation sessions deceived over all cells in the bin "
           "(user-cluster bootstrap CI). *Cells disabled* = threshold +inf. *Share of cells above alpha / above 2 alpha* is over enabled cells with at least 20 evaluation sessions: "
           "it shows how often a single calibration draw of that size leaves a role over the limit, which is a stricter question than the in-expectation guarantee.", ""]
    for key, rows in agg["by_cal_size"].items():
        proto, det, a = key.split("|")
        if det != "xgb":
            continue
        md += [f"**{proto} split, detector {det}, alpha = {float(a):.0%}**", "",
               "| calibration sessions per role | role cells | disabled | evaluation sessions | deceived | rate [95 % CI] | cells above alpha | cells above 2 alpha | significantly above alpha |",
               "|---|---|---|---|---|---|---|---|---|"]
        for r in rows:
            hi = "+" if r["n_cal_hi"] is None else f"-{r['n_cal_hi']}"
            ca = "n/a" if r["share_cells_above_alpha"] is None else f"{100 * r['share_cells_above_alpha']:.0f} %"
            c2 = "n/a" if r["share_cells_above_2alpha"] is None else f"{100 * r['share_cells_above_2alpha']:.0f} %"
            md.append(f"| {r['n_cal_lo']}{hi} | {r['role_cells']} | {r['cells_disabled']} | {r['legit_test_sessions']} | {r['deceived']} | "
                      f"{'n/a' if not r['legit_test_sessions'] else _row_fmt(r)} | {ca} | {c2} | {'YES' if r['above_alpha_significant'] else 'no'} |")
        md.append("")
    # ---- attacks
    md += ["## Attack sessions: deception rate and time to deception", "",
           "Per-role gate. Attack sessions in the evaluation period (the simulator's campaign count is fixed per period, **not** scaled with users, so there are the same ~80 attack campaigns "
           "at every size and the attack intervals do not tighten with population). *Gate state*: attack sessions whose staff role was enabled / disabled (+inf) in that seed's gate; "
           "unauthenticated attackers always use the pooled threshold. Time to deception = minutes from the session's first attack record to the first event over the threshold "
           "(negative or zero: deceived at or before the first attack record, because the session began earlier or the legitimate prelude already scored high).", ""]
    for proto in ("random", "temporal"):
        for det in ("xgb", "iforest"):
            md += [f"**{proto} split, detector {det}**", "",
                   "| alpha | users | attack sessions | deceived [95 % CI] | enabled-role attacks | disabled-role attacks | unauthenticated | full decoy (alpha/5) | median min to deception [95 % CI] | share deceived at/before first attack record |",
                   "|---|---|---|---|---|---|---|---|---|---|"]
            for a in map(str, ALPHAS):
                for s in sizes:
                    at = agg["sizes"][s]["protocols"][proto]["det"][det][a]["attack"]
                    g = at["by_gate_state"]
                    t = at["time_to_deception_min"]
                    tt = "n/a" if not t["n"] else f"{t['median']:.0f} [{t['median_ci'][0]:.0f}, {t['median_ci'][1]:.0f}] (n={t['n']})"
                    sh = "n/a" if not t["n"] else f"{100 * t['share_at_or_before_first_attack_record']:.0f} %"
                    f = lambda x: f"{_pct(x['rate'])} ({x['deceived']}/{x['sessions']})"  # noqa: E731
                    md.append(f"| {float(a):.0%} | {s} | {at['sessions']} | {_pct(at['rate'])} [{_pct(at['ci'][0])}, {_pct(at['ci'][1])}] | {f(g['enabled_role'])} | {f(g['disabled_role'])} | "
                              f"{f(g['unauthenticated'])} | {_pct(at['full_decoy_rate'])} | {tt} | {sh} |")
            md.append("")
    md += ["## Full-decoy level (alpha_full = alpha / 5), legitimate sessions, random split, xgb", "",
           "| alpha_full | users | legit sessions | rate [pooled CP] |", "|---|---|---|---|"]
    for a in map(str, ALPHAS):
        for s in sizes:
            x = agg["sizes"][s]["protocols"]["random"]["det"]["xgb"][a]["legit_full_level_alpha_full"]
            md.append(f"| {x['alpha_full']:.1%} | {s} | {x['n']} | {_pct(x['rate'])} [{_pct(x['cp'][0])}, {_pct(x['cp'][1])}] |")
    md.append("")
    cp = os.path.join(args.work, "cert_counts.json")
    if os.path.exists(cp):
        with open(cp) as f:
            ce = json.load(f)
        md += ["## CERT r4.2 (real-format event logs, local cache): per-role calibration counts", "",
               f"{ce['users_total']} users, {ce['post_legit_sessions']:,} legitimate sessions in the post-training half, {ce['roles']} LDAP roles (counts only; from the signed cache of "
               "`ml/datasets/cert_sessions.py`, same 50 % period cut and 50/50 calibration split of the post-training sessions). Roles with fewer than 800 post-training sessions "
               f"are pooled into `other_roles` by that experiment ({ce['other_roles_group']['roles']} roles; {ce['other_roles_group']['cal_random']} random-split calibration sessions in the pooled group).", "",
               f"Roles with at least 99 calibration sessions (finite threshold at alpha = 1 %): {ce['roles_with_cal_random_ge_99']} of {ce['roles']} (random split), "
               f"{ce['roles_with_cal_temporal_ge_99']} of {ce['roles']} (temporal). At least 19 (alpha = 5 %): {ce['roles_with_cal_random_ge_19']} (random), {ce['roles_with_cal_temporal_ge_19']} (temporal).", "",
               "| role | users | post-training legit sessions | calibration (random) | calibration (temporal) | pooled into other_roles by cert_sessions.py |", "|---|---|---|---|---|---|"]
        for r, v in sorted(ce["per_role"].items(), key=lambda kv: -kv[1]["post_sessions"]):
            md.append(f"| {r} | {v['users']} | {v['post_sessions']} | {v['cal_random']} | {v['cal_temporal']} | {'yes' if v['pooled_into_other'] else 'no'} |")
        md.append("")
    md += ["## Findings", "", "FINDINGS_PLACEHOLDER", ""]
    with open(os.path.join(OUT_DIR, "GATE_SCALING.md"), "w") as f:
        f.write("\n".join(md) + "\n")
    print("\n".join(md))


def cert_counts(work: str) -> dict | None:
    """Per-role calibration sizes on CERT r4.2 sessions, from the local signed cache written by ml/datasets/cert_sessions.py
    (nothing is downloaded or rebuilt; returns None when the cache is absent or not signed by this host). Counts only."""
    from model_integrity import read_signed_pickle
    cache = os.path.join(_ROOT, "data", "external", "cert", "r4.2", "session_events.pkl")
    E = read_signed_pickle(cache)
    if E is None:
        return None
    E = E[["sess", "date", "user", "role", "sess_mal"]]
    S = E.groupby("sess").agg(start=("date", "min"), user=("user", "first"), role=("role", "first"), mal=("sess_mal", "first"))
    cut = E["date"].min() + (E["date"].max() - E["date"].min()) * 0.5
    del E
    post = S[S["start"] >= cut]
    post_legit = post[~post["mal"]]
    rng = np.random.default_rng(17)
    in_cal = np.zeros(len(post), bool)
    in_cal[rng.choice(len(post), size=len(post) // 2, replace=False)] = True
    post = post.assign(cal_random=in_cal)
    mid = post["start"].quantile(0.5)
    post = post.assign(cal_temporal=post["start"] < mid)
    pl = post[~post["mal"]]
    g = pl.groupby("role").agg(users=("user", "nunique"), post_sessions=("user", "size"), cal_random=("cal_random", "sum"), cal_temporal=("cal_temporal", "sum"))
    pooled_counts = post.groupby("role").size()          # the grouping rule of cert_sessions.prepare (counts malicious sessions too)
    g["pooled_into_other"] = g.index.map(lambda r: bool(pooled_counts.get(r, 0) < 800))
    rows = {r: {k: int(v) if not isinstance(v, (bool, np.bool_)) else bool(v) for k, v in row.items()} for r, row in g.iterrows()}
    other = g[g["pooled_into_other"]][["post_sessions", "cal_random", "cal_temporal"]].sum()
    out = {"roles": len(g), "users_total": int(pl["user"].nunique()), "post_legit_sessions": int(len(pl)), "per_role": rows,
           "other_roles_group": {"roles": int(g["pooled_into_other"].sum()), "cal_random": int(other["cal_random"]), "cal_temporal": int(other["cal_temporal"])},
           "roles_with_cal_random_ge_99": int((g["cal_random"] >= 99).sum()), "roles_with_cal_random_ge_19": int((g["cal_random"] >= 19).sum()),
           "roles_with_cal_temporal_ge_99": int((g["cal_temporal"] >= 99).sum()), "roles_with_cal_temporal_ge_19": int((g["cal_temporal"] >= 19).sum())}
    return out


def args_days(cells: list[dict]) -> int:
    return cells[0]["days"] if cells else DAYS


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["run", "report", "cert"])
    ap.add_argument("--sizes", type=int, nargs="*", default=SIZES)
    ap.add_argument("--seeds", type=int, default=6)
    ap.add_argument("--days", type=int, default=DAYS)
    ap.add_argument("--work", default=WORK)
    args = ap.parse_args()
    if args.mode == "run":
        for seed in range(args.seeds):
            for size in args.sizes:
                r = run_cell(size, seed, args.days, args.work)
                print(f"n={size} seed={seed}: {r['rows']:,} rows, {r['attack_sessions']} attack sessions, {r['seconds']} s (sim {r['sim_seconds']} s)", flush=True)
    elif args.mode == "cert":
        r = cert_counts(args.work)
        if r is None:
            print("CERT cache missing or not signed by this host: skipped")
            return
        with open(os.path.join(args.work, "cert_counts.json"), "w") as f:
            json.dump(r, f, indent=1)
        print({k: v for k, v in r.items() if k != "per_role"})
    else:
        cells = []
        cdir = os.path.join(args.work, "cells")
        for fn in sorted(os.listdir(cdir)):
            if fn.endswith(".json"):
                with open(os.path.join(cdir, fn)) as f:
                    cells.append(json.load(f))
        agg = aggregate(cells)
        write_report(agg, args, cells)


if __name__ == "__main__":
    main()
