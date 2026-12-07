"""
baselines_ablation.py — how does the deployed XGBoost detector compare with published-style insider-threat /
UEBA methods, and which feature groups carry it?  Simulated data only.

For each seed (default 5): simulate 14 days / 120 users, build the 29 windowed features, split by time
70 / 15 / 15 % (train / validation / test) exactly as ml/train.py does, and hold the `credential_stuffing`
family out of training and validation (it only occurs in the test period; recall on it is also measured on
every one of its rows, as ml/evaluate.py does).

1. Baselines (scored on the TEST period; operating points are fixed on VALIDATION normal rows):
     xgboost      deployed model family (multiclass tier model, binary score = 1 - P(Low), as in train.py;
                  fixed configuration balanced / depth 6 / 1500 trees with early stopping on validation)
     iforest      Isolation Forest, normal rows only
     mahalanobis  one-class Mahalanobis distance to the normal training rows (ridge-regularised covariance)
     user_z       per-user z-score UEBA: per-user mean / sd of nine behaviour features on normal training rows
                  (shrunk to the pooled sd), score = largest upward z
     autoencoder  sklearn MLPRegressor 29-16-8-16-29, reconstruction error, normal rows only
     logistic     logistic regression, attack vs normal, balanced class weights
     tuned_rules  OR of per-feature thresholds, thresholds grid-searched on validation (coordinate descent);
                  score = max_i feature_i / threshold_i, so score >= 1 is the tuned rule itself
   Metrics: AUROC and AUPRC (attack vs normal), recall / precision at validation-chosen FPR of 1 % and 0.1 %,
   recall on the held-out family, High-tier recall at the operating point, and the same with the recon family
   (tier Low, log only) excluded from the positives.
2. Feature-group ablations: drop one group at a time and retrain XGBoost.
3. Across seeds: mean, 95 % bootstrap CI over seeds, paired tests of XGBoost vs each baseline (and full model
   vs each ablation): exact Wilcoxon signed-rank over seeds, and a paired cluster bootstrap inside each seed
   (clusters = entities, 200 resamples, averaged over seeds).

    .venv/bin/python ml/experiments/baselines_ablation.py --seeds 5
Writes evaluation/baselines_ablation.json and evaluation/BASELINES.md.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from datetime import datetime, timezone

import numpy as np
import pandas as pd
from scipy.stats import wilcoxon
from sklearn.ensemble import IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler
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

HOLDOUT = "credential_stuffing"
FPRS = {"1pct": 0.01, "0.1pct": 0.001}
OUT_DIR = os.path.join(_ROOT, "evaluation")
N_BOOT = 200

GROUPS = {
    "login_failure": ["f5_logins", "f5_login_failures", "f5_fail_ratio", "f1h_logins", "f1h_login_failures", "f1h_fail_ratio"],
    "volume_export": ["f5_ehr_reads", "f5_export_kb", "f5_requests", "f5_distinct_endpoints_max", "f5_internal_hosts_max",
                      "f1h_ehr_reads", "f1h_export_kb", "f1h_requests", "f1h_distinct_endpoints_max", "f1h_internal_hosts_max"],
    "timing_shift": ["hour_sin", "hour_cos", "is_weekend", "offshift_score"],
    "ip_context": ["ip_reputation", "is_internal_ip"],
    "entity_baseline_ratios": ["b24_reads_per_hour", "b24_export_per_hour", "ratio_reads_1h_vs_base", "ratio_export_1h_vs_base"],
    "cpu_memory": ["f5_cpu_max", "f5_mem_spike", "f1h_cpu_mean"],
}
assert sorted(sum(GROUPS.values(), [])) == sorted(FEATURE_NAMES), "feature groups must partition FEATURE_NAMES"

RULE_FEATURES = ["f5_login_failures", "f1h_login_failures", "f1h_export_kb", "f5_cpu_max", "f5_mem_spike", "f1h_internal_hosts_max",
                 "f1h_ehr_reads", "f1h_requests", "f5_requests", "f1h_distinct_endpoints_max", "ratio_reads_1h_vs_base",
                 "ratio_export_1h_vs_base"]
UEBA_FEATURES = ["f5_login_failures", "f5_requests", "f1h_ehr_reads", "f1h_export_kb", "f1h_requests",
                 "f1h_distinct_endpoints_max", "f1h_internal_hosts_max", "f5_cpu_max", "offshift_score"]
METHODS = ["xgboost", "iforest", "mahalanobis", "user_z", "autoencoder", "logistic", "tuned_rules"]


# --------------------------------------------------------------------------- data
def make_data(seed: int, days: int, users: int) -> pd.DataFrame:
    F = build_feature_table(pd.DataFrame(sim.Simulator(days, users, seed).run()))
    F["ts"] = pd.to_datetime(F["ts"], utc=True)
    t = F["ts"].sort_values().to_numpy()
    t_tr, t_va = t[int(len(t) * 0.70)], t[int(len(t) * 0.85)]
    F["split"] = np.where(F["ts"] < t_tr, "train", np.where(F["ts"] < t_va, "val", "test"))
    return F


def slog(x: np.ndarray) -> np.ndarray:
    return np.sign(x) * np.log1p(np.abs(x))


# --------------------------------------------------------------------------- scorers (each returns score for ALL rows)
def xgb_fit(F, tr, va, cols, seed, n_jobs):
    y = F["tier_label"].to_numpy(int)
    X = F[cols].to_numpy(float)
    m = XGBClassifier(objective="multi:softprob", num_class=3, n_estimators=1500, learning_rate=0.05, max_depth=6,
                      subsample=0.8, colsample_bytree=0.8, min_child_weight=2, reg_lambda=1.0, tree_method="hist",
                      random_state=seed, n_jobs=n_jobs, early_stopping_rounds=100, eval_metric="mlogloss")
    m.fit(X[tr], y[tr], sample_weight=compute_sample_weight("balanced", y[tr]), eval_set=[(X[va], y[va])], verbose=False)
    P = m.predict_proba(X)
    return 1.0 - P[:, 0], P


def score_iforest(F, tr_norm, seed, n_jobs):
    X = F[FEATURE_NAMES].to_numpy(float)
    iso = IsolationForest(n_estimators=300, max_samples=min(8192, int(tr_norm.sum())), random_state=seed, n_jobs=n_jobs)
    iso.fit(X[tr_norm])
    return -iso.score_samples(X)


def score_mahalanobis(F, tr_norm):
    X = slog(F[FEATURE_NAMES].to_numpy(float))
    mu = X[tr_norm].mean(0)
    sd = X[tr_norm].std(0) + 1e-6
    Z = (X - mu) / sd
    C = np.cov(Z[tr_norm].T) + 1e-3 * np.eye(Z.shape[1])
    Ci = np.linalg.inv(C)
    return np.sqrt(np.maximum(np.einsum("ij,jk,ik->i", Z, Ci, Z), 0.0))


def score_user_z(F, tr_norm):
    X = F[UEBA_FEATURES].copy()
    for c in UEBA_FEATURES:
        if c != "offshift_score":
            X[c] = np.log1p(X[c])
    X["user"] = F["user_id"].to_numpy()
    base = X[tr_norm]
    g_mu, g_sd = base[UEBA_FEATURES].mean(), base[UEBA_FEATURES].std() + 1e-6
    grp = base.groupby("user")[UEBA_FEATURES]
    n = grp.size()
    k = 50.0   # shrinkage of per-user sd towards the pooled sd
    u_mu = grp.mean()
    u_sd = np.sqrt((grp.var(ddof=0).mul(n, axis=0) + k * g_sd ** 2).div(n + k, axis=0))
    mu = u_mu.reindex(X["user"]).to_numpy()
    sd = u_sd.reindex(X["user"]).to_numpy()
    unseen = np.isnan(mu).any(1)           # users with no normal training history (external / new): pooled baseline
    mu[unseen] = g_mu.to_numpy()
    sd[unseen] = g_sd.to_numpy()
    sd = np.maximum(sd, 0.1 * g_sd.to_numpy())
    Z = (X[UEBA_FEATURES].to_numpy() - mu) / sd
    return Z.max(1)


def score_autoencoder(F, tr_norm, seed):
    X = slog(F[FEATURE_NAMES].to_numpy(float))
    sc = StandardScaler().fit(X[tr_norm])
    Z = sc.transform(X)
    rng = np.random.default_rng(seed)
    idx = np.flatnonzero(tr_norm)
    idx = rng.choice(idx, size=min(60000, len(idx)), replace=False)
    ae = MLPRegressor(hidden_layer_sizes=(16, 8, 16), activation="relu", solver="adam", learning_rate_init=2e-3, batch_size=512,
                      max_iter=60, early_stopping=True, n_iter_no_change=6, random_state=seed)
    ae.fit(Z[idx], Z[idx])
    return ((ae.predict(Z) - Z) ** 2).mean(1)


def score_logistic(F, tr, seed):
    X = slog(F[FEATURE_NAMES].to_numpy(float))
    sc = StandardScaler().fit(X[tr])
    Z = sc.transform(X)
    y = F["is_attack"].to_numpy(int)
    m = LogisticRegression(class_weight="balanced", max_iter=500, C=1.0, random_state=seed)
    m.fit(Z[tr], y[tr])
    return m.decision_function(Z)


def tune_rules(F, va_mask) -> tuple[dict, np.ndarray]:
    """Coordinate descent on validation: OR-rule of per-feature thresholds maximising validation recall of attacks
    with a penalty when the validation false-alarm rate exceeds 1 %. Returns thresholds and the score for all rows."""
    X = F[RULE_FEATURES].to_numpy(float)
    att = F["is_attack"].to_numpy(bool)
    vn, va_att = va_mask & ~att, va_mask & att
    grids = []
    for j in range(len(RULE_FEATURES)):
        q = np.quantile(X[vn, j], [0.9, 0.95, 0.98, 0.99, 0.995, 0.998, 0.999, 0.9995, 0.9999, 1.0])
        top = max(X[vn, j].max(), 1e-6)
        g = np.unique(np.maximum(np.concatenate([q, [top * 1.25, top * 2.0]]), 1e-6))
        grids.append(np.concatenate([g, [np.inf]]))
    thr = np.full(len(RULE_FEATURES), np.inf)

    def objective(t):
        flag_n = (X[vn] >= t).any(1)
        flag_a = (X[va_att] >= t).any(1)
        return flag_a.mean() - 5.0 * max(0.0, flag_n.mean() - 0.01) - 1e-4 * flag_n.mean()

    best = objective(thr)
    for _ in range(3):
        for j in range(len(RULE_FEATURES)):
            for v in grids[j]:
                t = thr.copy()
                t[j] = v
                o = objective(t)
                if o > best + 1e-12:
                    best, thr = o, t
    with np.errstate(divide="ignore", invalid="ignore"):
        ratio = np.where(np.isfinite(thr)[None, :], X / np.where(np.isfinite(thr), thr, 1.0)[None, :], 0.0)
    return {k: (float(v) if np.isfinite(v) else None) for k, v in zip(RULE_FEATURES, thr)}, ratio.max(1)


# --------------------------------------------------------------------------- metrics
def fast_auc_weighted(gid, ng, pos, w):
    """Weighted AUROC from precomputed score-tie groups (gid sorted ascending by score)."""
    p = np.bincount(gid, weights=w * pos, minlength=ng)
    n = np.bincount(gid, weights=w * (~pos), minlength=ng)
    P, N = p.sum(), n.sum()
    if P == 0 or N == 0:
        return np.nan
    below = np.cumsum(n) - n
    return float((p * (below + 0.5 * n)).sum() / (P * N))


def fast_ap_weighted(gid, ng, pos, w):
    """Weighted average precision (ties form one threshold), same definition as sklearn's."""
    p = np.bincount(gid, weights=w * pos, minlength=ng)[::-1]
    n = np.bincount(gid, weights=w * (~pos), minlength=ng)[::-1]
    P = p.sum()
    if P == 0:
        return np.nan
    tp, fp = np.cumsum(p), np.cumsum(n)
    return float((p / P * tp / np.maximum(tp + fp, 1e-12)).sum())


class Eval:
    """Everything needed to score one method on one seed, and to resample it paired with another."""
    def __init__(self, F, score, tr_ref, va, te, key, hold_key):
        att = F["is_attack"].to_numpy(bool)
        fam = F["attack_family"].to_numpy()
        tier = F["tier_label"].to_numpy(int)
        self.key = key
        vn = va & ~att
        self.thr = {k: float(np.quantile(score[vn], 1 - f)) for k, f in FPRS.items()}
        s_te = score[te]
        self.s_te = s_te
        self.att_te = att[te]
        self.fam_te = fam[te]
        self.tier_te = tier[te]
        self.hold = (fam == HOLDOUT)
        self.s_hold = score[self.hold]
        self.nonrecon_te = ~(self.fam_te == "recon")           # exclude recon rows (Low-tier attack) from the test
        self.ent = key
        self.hold_ent = hold_key
        u, self.gid = np.unique(s_te, return_inverse=True)
        self.ng = len(u)
        self.flags = {k: s_te > t for k, t in self.thr.items()}

    def metrics(self) -> dict:
        a, f, out = self.att_te, self.fam_te, {}
        out["auroc"] = float(roc_auc_score(a, self.s_te))
        out["auprc"] = float(average_precision_score(a, self.s_te))
        m = self.nonrecon_te
        out["auroc_nonrecon"] = float(roc_auc_score(a[m], self.s_te[m]))
        out["auprc_nonrecon"] = float(average_precision_score(a[m], self.s_te[m]))
        high = self.tier_te == 2
        for k in FPRS:
            fl = self.flags[k]
            out[f"fpr_{k}"] = float(fl[~a].mean())
            out[f"recall_{k}"] = float(fl[a].mean())
            out[f"precision_{k}"] = float((fl & a).sum() / max(fl.sum(), 1))
            out[f"recall_nonrecon_{k}"] = float(fl[a & m].mean())
            out[f"high_recall_{k}"] = float(fl[high].mean())
            out[f"high_precision_{k}"] = float((fl & high).sum() / max(fl.sum(), 1))
            out[f"holdout_recall_{k}"] = float((self.s_hold > self.thr[k]).mean())
            out[f"alerts_per_1000_normal_rows_{k}"] = 1000.0 * float(fl[~a].mean())
        return out

    def boot_values(self, w, wh, metric: str) -> float:
        a = self.att_te
        if metric == "auroc":
            return fast_auc_weighted(self.gid, self.ng, a, w)
        if metric == "auprc":
            return fast_ap_weighted(self.gid, self.ng, a, w)
        if metric.startswith("holdout_recall_"):
            return float((wh * (self.s_hold > self.thr[metric.split("recall_")[1]])).sum() / wh.sum())
        k = metric.split("recall_")[1]
        fl = self.flags[k]
        return float((w * (fl & a)).sum() / max((w * a).sum(), 1e-12))


def cluster_boot_diff(ea: Eval, eb: Eval, metrics: list[str], rng: np.random.Generator) -> dict:
    """Paired cluster bootstrap (entities resampled) of metric(ea) - metric(eb): returns N_BOOT differences."""
    codes, uniq = pd.factorize(ea.ent)
    nc = len(uniq)
    hcodes, huniq = pd.factorize(ea.hold_ent)
    nh = len(huniq)
    out = {m: np.empty(N_BOOT) for m in metrics}
    for b in range(N_BOOT):
        w = rng.multinomial(nc, np.full(nc, 1.0 / nc))[codes].astype(float)
        wh = rng.multinomial(nh, np.full(nh, 1.0 / nh))[hcodes].astype(float)
        for m in metrics:
            out[m][b] = ea.boot_values(w, wh, m) - eb.boot_values(w, wh, m)
    return out


BOOT_METRICS = ["auroc", "auprc", "recall_1pct", "recall_0.1pct", "holdout_recall_1pct"]
TABLE_METRICS = ["auroc", "auprc", "auroc_nonrecon", "auprc_nonrecon", "fpr_1pct", "recall_1pct", "precision_1pct", "recall_nonrecon_1pct",
                 "high_recall_1pct", "high_precision_1pct", "holdout_recall_1pct", "fpr_0.1pct", "recall_0.1pct", "precision_0.1pct",
                 "recall_nonrecon_0.1pct", "high_recall_0.1pct", "high_precision_0.1pct", "holdout_recall_0.1pct"]


# --------------------------------------------------------------------------- one seed
def run_seed(seed: int, days: int, users: int, n_jobs: int, ablate: bool) -> dict:
    t0 = time.time()
    F = make_data(seed, days, users)
    fam = F["attack_family"].to_numpy()
    spl = F["split"].to_numpy()
    tr = (spl == "train") & (fam != HOLDOUT)
    va = (spl == "val") & (fam != HOLDOUT)
    te = spl == "test"
    tr_norm = tr & (fam == "normal")
    rng = np.random.default_rng(10_000 + seed)
    res = {"seed": seed, "rows": int(len(F)), "test_rows": int(te.sum()), "test_attack_rows": int(F["is_attack"].to_numpy(bool)[te].sum()),
           "test_holdout_rows": int((fam[te] == HOLDOUT).sum()), "holdout_rows_all": int((fam == HOLDOUT).sum()),
           "methods": {}, "ablations": {}, "boot_vs_xgb": {}, "boot_ablation": {}}
    ent = F["entity"].to_numpy()[te]
    hold_ent = F["entity"].to_numpy()[fam == HOLDOUT]
    scores, extra = {}, {}
    s, P = xgb_fit(F, tr, va, FEATURE_NAMES, seed, n_jobs)
    scores["xgboost"] = s
    pred = P.argmax(1)
    hi = F["tier_label"].to_numpy(int)[te] == 2
    pt = pred[te]
    extra["xgboost_native_argmax"] = {"high_recall": float((pt[hi] == 2).mean()), "high_precision": float((hi & (pt == 2)).sum() / max((pt == 2).sum(), 1)),
                                      "attack_recall_pred_ge_medium": float((pt[F["is_attack"].to_numpy(bool)[te]] >= 1).mean()),
                                      "false_alarm_rate_pred_ge_medium": float((pt[~F["is_attack"].to_numpy(bool)[te]] >= 1).mean())}
    scores["iforest"] = score_iforest(F, tr_norm, seed, n_jobs)
    scores["mahalanobis"] = score_mahalanobis(F, tr_norm)
    scores["user_z"] = score_user_z(F, tr_norm)
    scores["autoencoder"] = score_autoencoder(F, tr_norm, seed)
    scores["logistic"] = score_logistic(F, tr, seed)
    thr, scores["tuned_rules"] = tune_rules(F, va)
    extra["tuned_rules_thresholds"] = thr
    att = F["is_attack"].to_numpy(bool)
    flag = scores["tuned_rules"] >= 1.0
    extra["tuned_rules_native"] = {"fpr_test": float(flag[te & ~att].mean()), "recall_test": float(flag[te & att].mean()),
                                   "holdout_recall": float(flag[fam == HOLDOUT].mean()),
                                   "precision_test": float((flag & te & att).sum() / max((flag & te).sum(), 1))}
    evs = {k: Eval(F, v, tr, va, te, ent, hold_ent) for k, v in scores.items()}
    for k, e in evs.items():
        res["methods"][k] = e.metrics()
    res["extra"] = extra
    for k in METHODS[1:]:
        d = cluster_boot_diff(evs["xgboost"], evs[k], BOOT_METRICS, rng)
        res["boot_vs_xgb"][k] = {m: v.tolist() for m, v in d.items()}
    print(f"  seed {seed}: baselines done {time.time() - t0:.0f}s", flush=True)

    if ablate:
        full = evs["xgboost"]
        for g, cols in GROUPS.items():
            keep = [c for c in FEATURE_NAMES if c not in cols]
            sg, _ = xgb_fit(F, tr, va, keep, seed, n_jobs)
            eg = Eval(F, sg, tr, va, te, ent, hold_ent)
            res["ablations"][g] = eg.metrics() | {"n_features_left": len(keep)}
            d = cluster_boot_diff(full, eg, BOOT_METRICS, rng)
            res["boot_ablation"][g] = {m: v.tolist() for m, v in d.items()}
            print(f"  seed {seed}: ablation -{g} done {time.time() - t0:.0f}s", flush=True)
    res["seconds"] = round(time.time() - t0, 1)
    return res


# --------------------------------------------------------------------------- statistics
def boot_ci(x: np.ndarray, rng, n=10000) -> list[float]:
    x = np.asarray(x, float)
    means = rng.choice(x, size=(n, len(x)), replace=True).mean(1)
    return [float(np.percentile(means, 2.5)), float(np.percentile(means, 97.5))]


def summarise_metric(vals: np.ndarray, rng) -> dict:
    return {"mean": float(np.mean(vals)), "ci95": boot_ci(vals, rng), "per_seed": [float(v) for v in vals]}


def paired(a: np.ndarray, b: np.ndarray, boots: np.ndarray | None, rng) -> dict:
    """a - b over seeds. Wilcoxon is exact (two-sided); with n seeds its smallest possible p is 2 / 2^n, so with 5 seeds
    nothing can reach 0.05. `p_cluster_boot` pools the within-seed entity-cluster bootstrap and is the more
    powerful (but only within-simulator-seed) test."""
    d = a - b
    out = {"mean_diff": float(d.mean()), "ci95_diff": boot_ci(d, rng), "seeds_a_better": int((d > 0).sum()), "n_seeds": int(len(d))}
    if np.allclose(d, 0):
        out["p_wilcoxon"] = 1.0
    else:
        try:
            out["p_wilcoxon"] = float(wilcoxon(d, method="exact").pvalue)
        except Exception:
            out["p_wilcoxon"] = None
    if boots is not None:
        out["p_cluster_boot"] = float(min(1.0, 2 * min((boots <= 0).mean(), (boots >= 0).mean()) + 1.0 / (len(boots) + 1)))
        out["ci95_cluster_boot_diff"] = [float(np.percentile(boots, 2.5)), float(np.percentile(boots, 97.5))]
    return out


def aggregate(runs: list[dict]) -> dict:
    rng = np.random.default_rng(12345)
    out = {"methods": {}, "vs_xgboost": {}, "ablations": {}, "ablation_vs_full": {}}
    for m in METHODS:
        out["methods"][m] = {k: summarise_metric(np.array([r["methods"][m][k] for r in runs]), rng) for k in TABLE_METRICS}
    for m in METHODS[1:]:
        out["vs_xgboost"][m] = {}
        for k in TABLE_METRICS:
            a = np.array([r["methods"]["xgboost"][k] for r in runs])
            b = np.array([r["methods"][m][k] for r in runs])
            bt = None
            if k in BOOT_METRICS:
                bt = np.mean([r["boot_vs_xgb"][m][k] for r in runs], axis=0)
            out["vs_xgboost"][m][k] = paired(a, b, bt, rng)
    if runs[0]["ablations"]:
        out["ablations"]["full"] = out["methods"]["xgboost"]
        for g in GROUPS:
            out["ablations"][g] = {k: summarise_metric(np.array([r["ablations"][g][k] for r in runs]), rng) for k in TABLE_METRICS}
            out["ablation_vs_full"][g] = {}
            for k in TABLE_METRICS:
                a = np.array([r["methods"]["xgboost"][k] for r in runs])
                b = np.array([r["ablations"][g][k] for r in runs])
                bt = np.mean([r["boot_ablation"][g][k] for r in runs], axis=0) if k in BOOT_METRICS else None
                out["ablation_vs_full"][g][k] = paired(a, b, bt, rng)
    out["extra"] = {
        "xgboost_native_argmax": {k: float(np.mean([r["extra"]["xgboost_native_argmax"][k] for r in runs])) for k in runs[0]["extra"]["xgboost_native_argmax"]},
        "tuned_rules_native": {k: float(np.mean([r["extra"]["tuned_rules_native"][k] for r in runs])) for k in runs[0]["extra"]["tuned_rules_native"]},
    }
    return out


# --------------------------------------------------------------------------- report
def pc(x, d=1):
    return "n/a" if x is None else f"{100 * x:.{d}f} %"


def cell(s, pct=True, d=3):
    if pct:
        return f"{100 * s['mean']:.1f} [{100 * s['ci95'][0]:.1f}, {100 * s['ci95'][1]:.1f}]"
    return f"{s['mean']:.{d}f} [{s['ci95'][0]:.{d}f}, {s['ci95'][1]:.{d}f}]"


def sig(p):
    return "n/a" if p is None else (f"{p:.3f}" if p >= 0.001 else "<0.001")


def verdict(t: dict, metric: str) -> str:
    """Plain-language outcome for XGBoost minus baseline on a higher-is-better metric."""
    d = t["mean_diff"]
    lo, hi = t.get("ci95_cluster_boot_diff", t["ci95_diff"])
    pb = t.get("p_cluster_boot")
    if pb is None:
        return "not tested (no cluster bootstrap for this metric)"
    if pb < 0.05:
        return "XGBoost better" if d > 0 else "BASELINE better"
    return "no significant difference"


def write_report(runs, agg, args, wall) -> None:
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(os.path.join(OUT_DIR, "baselines_ablation.json"), "w") as f:
        json.dump({"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                   "data": "SYNTHETIC: ml/simulate_events.py; no real hospital traffic", "args": vars(args),
                   "groups": GROUPS, "summary": agg,
                   "runs": [{k: v for k, v in r.items() if k not in ("boot_vs_xgb", "boot_ablation")} for r in runs],
                   "wall_seconds": round(wall)}, f, indent=2, default=float)
    M = agg["methods"]
    r0 = runs[0]
    n = len(runs)
    md = [
        "# Baselines and ablations: SentiHealth XGBoost vs published-style insider-threat / UEBA detectors", "",
        f"Generated {datetime.now(timezone.utc).isoformat(timespec='seconds')}. **All data is simulated** (`ml/simulate_events.py`, "
        f"{args.days} days, {args.users} users per seed, {n} seeds: {', '.join(str(r['seed']) for r in runs)}). Normal behaviour and attacks were written by "
        "the same author as the features and the detectors, so these numbers compare methods on a synthetic benchmark; they are not evidence of "
        "performance on real hospital logs, and a method that happens to match the simulator's structure (for example a supervised model "
        "trained on the same attack generators) is favoured.", "",
        "## Protocol", "",
        "- Per seed: simulate, build the 29 windowed features, split by time 70 / 15 / 15 % (train / validation / test), as `ml/train.py` does. "
        f"`{HOLDOUT}` is removed from training and validation; it appears only in the test period. Held-out-family recall is measured on every row of that family.",
        f"- Test period per seed: about {int(np.mean([r['test_rows'] for r in runs])):,} rows, {int(np.mean([r['test_attack_rows'] for r in runs]))} attack rows "
        f"({int(np.mean([r['test_holdout_rows'] for r in runs]))} of the held-out family). A row is one entity-minute (user@ip); consecutive rows of one campaign are not independent.",
        "- Target: attack (any family, including `recon`, which the tier model labels Low) vs normal. Columns marked *non-recon* leave recon rows out of the positives.",
        "- Operating points: the score threshold is the 99th (1 % FPR) or 99.9th (0.1 % FPR) percentile of validation normal rows, then applied unchanged to the test period. "
        "The *test FPR* column shows what actually happened; where it differs from the target, the validation-to-test shift in normal behaviour is the reason.",
        "- Baselines: `xgboost` (the deployed model family: multiclass tier model, score = 1 - P(Low); one fixed configuration, balanced weights, depth 6, early stopping on validation, "
        "no isotonic calibration since it does not change ranking), `iforest` (normal rows only), `mahalanobis` (one-class, normal rows), `user_z` (per-user z-score UEBA on nine behaviour features), "
        "`autoencoder` (sklearn MLPRegressor 29-16-8-16-29, reconstruction error), `logistic` (balanced), `tuned_rules` (OR of per-feature thresholds grid-searched on validation by coordinate descent; see the thresholds in the JSON).",
        f"- Statistics: mean over seeds with a 95 % bootstrap interval of the mean over seeds, in brackets. With {n} seeds this interval is coarse. Paired tests of XGBoost minus the baseline: "
        f"exact Wilcoxon signed-rank over seeds (with {n} seeds its smallest possible two-sided p is {2 / 2 ** n:.4f}, so it cannot reach 0.05 for n <= 5), "
        f"and a paired entity-cluster bootstrap inside each seed ({N_BOOT} resamples, differences averaged over seeds; it covers sampling variation of entities within the simulator, not variation of the simulator itself). "
        "A result is called significant below only if the cluster-bootstrap p < 0.05.", "",
        "## Table 1: ranking quality (attack vs normal, test period; mean over seeds [95 % CI])", "",
        "| method | AUROC | AUPRC | AUROC non-recon | AUPRC non-recon |", "|---|---|---|---|---|"]
    for m in METHODS:
        x = M[m]
        md.append(f"| {m} | {cell(x['auroc'], False)} | {cell(x['auprc'], False)} | {cell(x['auroc_nonrecon'], False)} | {cell(x['auprc_nonrecon'], False)} |")
    for k, title in (("1pct", "Table 2: operating point at 1 % FPR chosen on validation (%)"), ("0.1pct", "Table 3: operating point at 0.1 % FPR chosen on validation (%)")):
        md += ["", f"## {title}", "",
               "| method | test FPR | attack recall | recall non-recon | attack precision | High-tier recall | High-tier precision | held-out family recall |", "|---|---|---|---|---|---|---|---|"]
        for m in METHODS:
            x = M[m]
            md.append(f"| {m} | {cell(x[f'fpr_{k}'])} | {cell(x[f'recall_{k}'])} | {cell(x[f'recall_nonrecon_{k}'])} | {cell(x[f'precision_{k}'])} | "
                      f"{cell(x[f'high_recall_{k}'])} | {cell(x[f'high_precision_{k}'])} | {cell(x[f'holdout_recall_{k}'])} |")
    ex = agg["extra"]
    md += ["", "High-tier recall = share of tier-High rows flagged at the operating point; High-tier precision = share of flagged rows that are tier High "
           "(flags also include Medium and Low attacks, so this is low by construction for a binary detector).", "",
           f"Deployed XGBoost with its native argmax tier (no threshold tuning): High-tier recall {pc(ex['xgboost_native_argmax']['high_recall'])}, "
           f"High-tier precision {pc(ex['xgboost_native_argmax']['high_precision'])}, attack recall at predicted tier >= Medium {pc(ex['xgboost_native_argmax']['attack_recall_pred_ge_medium'])} "
           f"at {pc(ex['xgboost_native_argmax']['false_alarm_rate_pred_ge_medium'], 3)} false alarms. "
           f"The tuned rule at its own native threshold (score >= 1): test FPR {pc(ex['tuned_rules_native']['fpr_test'], 2)}, recall {pc(ex['tuned_rules_native']['recall_test'])}, "
           f"precision {pc(ex['tuned_rules_native']['precision_test'])}, held-out family recall {pc(ex['tuned_rules_native']['holdout_recall'])}.", ""]
    md += ["## Table 4: XGBoost minus each baseline, paired tests", "",
           "Mean difference over seeds (percentage points for recall, absolute for AUROC/AUPRC); p from the within-seed cluster bootstrap where available, otherwise Wilcoxon over seeds. "
           "'W' is the exact Wilcoxon p over seeds. Seeds won = seeds in which XGBoost is higher.", "",
           "| baseline | metric | XGB minus baseline | seeds won | p (cluster boot) | p (W) | outcome |", "|---|---|---|---|---|---|---|"]
    show = [("auroc", "AUROC", False), ("auprc", "AUPRC", False), ("recall_1pct", "recall @1 % FPR", True),
            ("recall_0.1pct", "recall @0.1 % FPR", True), ("holdout_recall_1pct", "held-out recall @1 %", True)]
    for m in METHODS[1:]:
        for k, label, isp in show:
            t = agg["vs_xgboost"][m][k]
            dv = f"{100 * t['mean_diff']:+.1f} pp" if isp else f"{t['mean_diff']:+.3f}"
            md.append(f"| {m} | {label} | {dv} | {t['seeds_a_better']}/{t['n_seeds']} | {sig(t.get('p_cluster_boot'))} | {sig(t['p_wilcoxon'])} | {verdict(t, k)} |")
    md += ["", "## Where baselines win or XGBoost's advantage is not significant", ""]
    wins, nots = [], []
    for m in METHODS[1:]:
        for k, label, isp in show:
            t = agg["vs_xgboost"][m][k]
            v = verdict(t, k)
            if v == "BASELINE better":
                wins.append(f"- **{m}** beats XGBoost on {label} ({100 * t['mean_diff']:+.1f} pp / {t['mean_diff']:+.3f} for XGBoost minus baseline).")
            elif v == "no significant difference":
                nots.append(f"{m} / {label}")
    md += wins or ["- No baseline is significantly better than XGBoost on the five headline comparisons."]
    md += ["", "No significant difference (cluster-bootstrap p >= 0.05): " + ("; ".join(nots) if nots else "none") + ".", ""]

    md += ["## Table 5: feature-group ablation (XGBoost retrained without one group; mean over seeds [95 % CI])", ""]
    if agg["ablations"]:
        md += ["Groups: " + "; ".join(f"**{g}** ({len(c)}: {', '.join(c)})" for g, c in GROUPS.items()), "",
               "| dropped group | AUROC | AUPRC | recall @1 % FPR | test FPR @1 % | recall @0.1 % FPR | held-out family recall @1 % | High-tier recall @1 % |", "|---|---|---|---|---|---|---|---|"]
        for g in ["full"] + list(GROUPS):
            x = agg["ablations"][g]
            md.append(f"| {'(none, full model)' if g == 'full' else g} | {cell(x['auroc'], False)} | {cell(x['auprc'], False)} | {cell(x['recall_1pct'])} | {cell(x['fpr_1pct'])} | "
                      f"{cell(x['recall_0.1pct'])} | {cell(x['holdout_recall_1pct'])} | {cell(x['high_recall_1pct'])} |")
        md += ["", "Full model minus ablated model (positive = the group helps):", "",
               "| dropped group | metric | full minus ablated | seeds where group helps | p (cluster boot) | p (W) | outcome |", "|---|---|---|---|---|---|---|"]
        for g in GROUPS:
            for k, label, isp in show:
                t = agg["ablation_vs_full"][g][k]
                dv = f"{100 * t['mean_diff']:+.1f} pp" if isp else f"{t['mean_diff']:+.4f}"
                v = verdict(t, k).replace("XGBoost better", "group helps").replace("BASELINE better", "group HURTS").replace("no significant difference", "no significant effect")
                md.append(f"| {g} | {label} | {dv} | {t['seeds_a_better']}/{t['n_seeds']} | {sig(t.get('p_cluster_boot'))} | {sig(t['p_wilcoxon'])} | {v} |")
    md += ["", "## Honest caveats", "",
           "- Simulated data: attacks and normal traffic come from `ml/simulate_events.py`; a supervised model trained on the same generators sees the same attack signatures at test time. "
           "Performance on real traffic is unknown. The only genuinely unseen family here is the held-out `credential_stuffing` (6 campaigns per seed at the default size).",
           f"- {n} seeds, and campaigns per family are few (about 6 to 18 per seed), so seed-level intervals are wide; seed-level Wilcoxon cannot reach p < 0.05 with 5 seeds. "
           "The within-seed cluster bootstrap resamples entities only and treats the simulator's design as fixed, so its p-values are optimistic about generalisation.",
           "- Rows are entity-minutes, highly autocorrelated; FPR and recall are per row, not per alert or per campaign.",
           "- The XGBoost here is one fixed configuration (not train.py's four-way selection) and its score is 1 - P(Low), so it ranks recon (tier Low) as normal by design; see the non-recon columns.",
           "- The simulator's CPU baseline and re-login behaviour were changed shortly before this run; numbers are not comparable to earlier simulator versions.",
           "- Thresholds at 0.1 % FPR rest on a few hundred validation normal rows per seed at most; test FPR may differ noticeably from the target.",
           f"- Wall time {wall / 60:.0f} minutes for {n} seeds.", ""]
    with open(os.path.join(OUT_DIR, "BASELINES.md"), "w") as f:
        f.write("\n".join(md))
    print("\n".join(md))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--days", type=int, default=14)
    ap.add_argument("--users", type=int, default=120)
    ap.add_argument("--n-jobs", type=int, default=4)
    ap.add_argument("--no-ablation", action="store_true")
    ap.add_argument("--tmp", default=os.path.join(tempfile.gettempdir(), "sentihealth", "baselines"))
    args = ap.parse_args()
    os.makedirs(args.tmp, exist_ok=True)
    t0 = time.time()
    runs = []
    for s in range(args.seeds):
        cache = os.path.join(args.tmp, f"seed{s}_{args.days}_{args.users}.json")
        if os.path.exists(cache):
            r = json.load(open(cache))
        else:
            r = run_seed(s, args.days, args.users, args.n_jobs, not args.no_ablation)
            json.dump(r, open(cache, "w"), default=float)
        print(f"seed {s}: {r['rows']:,} rows, {r['seconds']} s", flush=True)
        runs.append(r)
    write_report(runs, aggregate(runs), args, time.time() - t0)


if __name__ == "__main__":
    main()
