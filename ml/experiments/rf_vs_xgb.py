#!/usr/bin/env python3
"""
rf_vs_xgb.py - is the calibrated Random Forest really better than the calibrated XGBoost on the simulator?

evaluation/REPORT.md shows one test split: RF High precision 0.988 vs XGBoost 0.69, macro-F1 0.977 vs 0.879. This
script asks whether that survives (a) eight independent simulator+model seeds, (b) a campaign-level rather than
row-level bootstrap, (c) user-disjoint splits, (d) leakage checks, (e) separating the decision policy from the
probabilities.

Models are trained EXACTLY as ml/train.py does (imports its split and cost matrix; same hyper-parameters, XGBoost
configuration picked on validation macro-F1, isotonic calibration on the validation period).

Stages (each writes under SCRATCH; nothing is written to models/ or data/):
    python ml/experiments/rf_vs_xgb.py run --seeds 0 1 2 3          # train + evaluate, per seed
    python ml/experiments/rf_vs_xgb.py checks                       # leakage sanity checks (seed 0)
    python ml/experiments/rf_vs_xgb.py aggregate                    # write evaluation/RF_VS_XGB.{md,json}

Variants (a variant = how train/val/test are cut):
    temporal        train.py's split: first 70 % / next 15 % / last 15 % of time
    ud_temporal     users disjoint across train/val/test AND test only after all training data (val: pre-test, test: last 30 %)
    ud_random       users disjoint, any time (bigger test set)
    abl_no_ip / abl_no_baseline / abl_no_time   temporal split with a feature group removed
"""
from __future__ import annotations

import argparse
import json
import os
import pickle
import sys
import tempfile
import time
import warnings

import numpy as np
import pandas as pd

_HERE = os.path.dirname(os.path.abspath(__file__))
_ML = os.path.dirname(_HERE)
_ROOT = os.path.dirname(_ML)
for p in (_ROOT, _ML):
    if p not in sys.path:
        sys.path.insert(0, p)

from sklearn.calibration import CalibratedClassifierCV  # noqa: E402
from sklearn.ensemble import RandomForestClassifier  # noqa: E402
from sklearn.frozen import FrozenEstimator  # noqa: E402
from sklearn.metrics import (average_precision_score, f1_score, log_loss,  # noqa: E402
                             precision_recall_fscore_support, roc_auc_score)
from sklearn.utils.class_weight import compute_sample_weight  # noqa: E402
from xgboost import XGBClassifier  # noqa: E402

from features import FEATURE_NAMES, build_feature_table  # noqa: E402
from simulate_events import Simulator  # noqa: E402
from train import cost_matrix, temporal_split  # noqa: E402
from evaluate import cost_policy, ece  # noqa: E402

warnings.filterwarnings("ignore")
SCRATCH = os.path.join(tempfile.gettempdir(), "sentihealth", "rfxgb")
EVAL_DIR = os.path.join(_ROOT, "evaluation")
HOLDOUT = "credential_stuffing"
TIERS = ["Low", "Medium", "High"]
C = np.asarray(cost_matrix())
NJOBS = int(os.environ.get("RFXGB_NJOBS", "4"))
GROUPS = {
    "abl_no_ip": ["ip_reputation", "is_internal_ip"],
    "abl_no_baseline": ["b24_reads_per_hour", "b24_export_per_hour", "ratio_reads_1h_vs_base", "ratio_export_1h_vs_base"],
    "abl_no_time": ["hour_sin", "hour_cos", "is_weekend", "offshift_score"],
}


# ----------------------------------------------------------------------------- data
def get_features(seed: int, days: int = 14, users: int = 120) -> pd.DataFrame:
    path = os.path.join(SCRATCH, f"features_seed{seed}.pkl")
    if os.path.exists(path):
        return pd.read_pickle(path)
    recs = Simulator(days, users, seed).run()
    df = pd.DataFrame(recs)
    F = build_feature_table(df)
    F["ts"] = pd.to_datetime(F["ts"], utc=True)
    F.to_pickle(path)
    return F


def unit_of(F: pd.DataFrame) -> np.ndarray:
    """Identity unit for user-disjoint splits: the user, or the campaign for the anonymous attackers."""
    u = F["user_id"].astype(str).to_numpy()
    anon = u == "anonymous"
    return np.where(anon, F["campaign_id"].astype(str).to_numpy(), u)


def split_masks(F: pd.DataFrame, variant: str, seed: int):
    """Returns tr, va, te boolean arrays (te EXCLUDES the held-out family; it is evaluated separately)."""
    fam = F["attack_family"].to_numpy()
    sp = temporal_split(F)["split"]
    not_h = fam != HOLDOUT
    if variant in ("temporal",) or variant.startswith("abl_"):
        return (sp == "train") & not_h, (sp == "val") & not_h, (sp == "test") & not_h
    units = unit_of(F)
    # assign each unit to a group; units of the held-out family are irrelevant (their rows are never trained on)
    uniq = np.array(sorted(set(units)))
    rng = np.random.default_rng(1000 + seed)
    perm = rng.permutation(len(uniq))
    grp = np.empty(len(uniq), dtype=int)
    n = len(uniq)
    grp[perm[: int(0.70 * n)]] = 0
    grp[perm[int(0.70 * n): int(0.85 * n)]] = 1
    grp[perm[int(0.85 * n):]] = 2
    g = grp[np.searchsorted(uniq, units)]
    if variant == "ud_temporal":
        # the strict cut (val users x val period) is too small to hold all three classes, so validation uses its users
        # over the whole pre-test time and the test users are taken over the last 30 % of the period (after all training data)
        late = sp != "train"
        return ((g == 0) & (sp == "train") & not_h, (g == 1) & (sp != "test") & not_h, (g == 2) & late & not_h)
    if variant == "ud_random":
        return (g == 0) & not_h, (g == 1) & not_h, (g == 2) & not_h
    raise ValueError(variant)


# ----------------------------------------------------------------------------- models (as ml/train.py)
def fit_models(Xtr, ytr, Xva, yva, seed: int) -> dict:
    t0 = time.time()
    candidates = [("balanced_d6", True, 6), ("unweighted_d6", False, 6), ("balanced_d8", True, 8), ("unweighted_d8", False, 8)]
    best = None
    for name, weighted, depth in candidates:
        m = XGBClassifier(objective="multi:softprob", num_class=3, n_estimators=1500, learning_rate=0.05,
                          max_depth=depth, subsample=0.8, colsample_bytree=0.8, min_child_weight=2,
                          reg_lambda=1.0, tree_method="hist", random_state=seed, n_jobs=NJOBS,
                          early_stopping_rounds=100, eval_metric="mlogloss")
        sw = compute_sample_weight("balanced", ytr) if weighted else None
        m.fit(Xtr, ytr, sample_weight=sw, eval_set=[(Xva, yva)], verbose=False)
        f1 = f1_score(yva, m.predict(Xva), average="macro")
        if best is None or f1 > best[0]:
            best = (f1, name, m)
    xgb = best[2]
    xgb_cal = CalibratedClassifierCV(FrozenEstimator(xgb), method="isotonic").fit(Xva, yva)
    t_x = time.time() - t0
    t0 = time.time()
    rf = RandomForestClassifier(n_estimators=300, min_samples_leaf=2, class_weight="balanced_subsample",
                                random_state=seed, n_jobs=NJOBS).fit(Xtr, ytr)
    rf_f1 = f1_score(yva, rf.predict(Xva), average="macro")
    rf_cal = CalibratedClassifierCV(FrozenEstimator(rf), method="isotonic").fit(Xva, yva)
    return {"xgb": xgb, "xgb_cal": xgb_cal, "rf": rf, "rf_cal": rf_cal, "xgb_cfg": best[1], "xgb_val_f1": float(best[0]),
            "rf_val_f1": float(rf_f1), "xgb_trees": int(xgb.best_iteration + 1), "t_xgb": t_x, "t_rf": time.time() - t0,
            "supervised_choice_by_train_py": "rf_calibrated" if rf_f1 > best[0] else "xgb_calibrated"}


def probs(M: dict, X: np.ndarray) -> dict:
    """The four probability sets: calibrated and raw for each model."""
    return {"xgb_cal": M["xgb_cal"].predict_proba(X), "rf_cal": M["rf_cal"].predict_proba(X),
            "xgb_raw": M["xgb"].predict_proba(X), "rf_raw": M["rf"].predict_proba(X)}


# ----------------------------------------------------------------------------- metrics
def prf(y, pred) -> dict:
    p, r, f, s = precision_recall_fscore_support(y, pred, labels=[0, 1, 2], zero_division=0)
    return {"macro_f1": float(f.mean()), "high_precision": float(p[2]), "high_recall": float(r[2]),
            "medium_precision": float(p[1]), "medium_recall": float(r[1]), "low_precision": float(p[0]), "low_recall": float(r[0]),
            "accuracy": float((y == pred).mean()), "n_pred_high": int((pred == 2).sum()), "n_pred_medium": int((pred == 1).sum())}


def prob_quality(y, P) -> dict:
    out = {"logloss": float(log_loss(y, np.clip(P, 1e-6, 1), labels=[0, 1, 2])), "ece": float(ece(P, y)),
           "brier": float(np.mean(np.sum((P - np.eye(3)[y]) ** 2, axis=1)))}
    present = [k for k in range(3) if (y == k).any() and (y != k).any()]
    for k in present:
        out[f"ap_{TIERS[k].lower()}"] = float(average_precision_score((y == k).astype(int), P[:, k]))
        out[f"auc_{TIERS[k].lower()}"] = float(roc_auc_score((y == k).astype(int), P[:, k]))
    return out


def cluster_ids(T: pd.DataFrame) -> np.ndarray:
    camp = T["campaign_id"].astype(str).to_numpy()
    return np.where(camp != "", camp, "ent:" + T["entity"].astype(str).to_numpy())


def cluster_counts(y, pred, cl) -> dict:
    codes, names = pd.factorize(cl)
    cnt = np.bincount(codes * 9 + y * 3 + pred, minlength=len(names) * 9).reshape(len(names), 9)
    return {"names": [str(n) for n in names], "counts": cnt.tolist()}


def campaign_table(T: pd.DataFrame, preds: dict) -> list[dict]:
    """One record per attack campaign: did each system flag it (any row >= Medium), flag it High, get the majority tier."""
    camp = T["campaign_id"].astype(str).to_numpy()
    fam = T["attack_family"].to_numpy()
    y = T["tier_label"].to_numpy()
    rows = []
    for c in sorted(set(camp) - {""}):
        m = camp == c
        r = {"campaign": c, "family": str(fam[m][0]), "tier": int(y[m].max()), "rows": int(m.sum())}
        for k, pr in preds.items():
            pm = pr[m]
            r[k] = {"detected": bool((pm >= 1).any()), "high": bool((pm == 2).any()),
                    "frac_ge_true": float((pm >= y[m]).mean()), "majority_correct": bool(np.bincount(pm, minlength=3).argmax() == r["tier"])}
        rows.append(r)
    return rows


def family_table(T: pd.DataFrame, preds: dict) -> dict:
    fam = T["attack_family"].to_numpy()
    y = T["tier_label"].to_numpy()
    camp = T["campaign_id"].astype(str).to_numpy()
    out = {}
    for f in sorted(set(fam)):
        m = fam == f
        e = {"rows": int(m.sum()), "tier": int(y[m].max()), "campaigns": int(len(set(camp[m]) - {""}))}
        for k, pr in preds.items():
            e[k] = {"pred_counts": np.bincount(pr[m], minlength=3).tolist(),
                    "row_detect": float((pr[m] >= 1).mean())}
            if f != "normal":
                e[k]["campaign_detect"] = float(pd.Series(pr[m] >= 1).groupby(camp[m]).any().mean())
        out[f] = e
    return out


def straddlers(F: pd.DataFrame, te_mask: np.ndarray) -> set:
    """Campaigns that have rows in the test set AND rows in the training or validation periods."""
    sp = temporal_split(F)["split"]
    camp = F["campaign_id"].astype(str).to_numpy()
    in_te = set(camp[te_mask & (camp != "")])
    earlier = set(camp[(sp != "test") & (camp != "")])
    return in_te & earlier


# ----------------------------------------------------------------------------- one (seed, variant)
def run_variant(seed: int, variant: str, F: pd.DataFrame, do_perm: bool = False) -> dict:
    cols = [c for c in FEATURE_NAMES if c not in GROUPS.get(variant, [])]
    tr, va, te = split_masks(F, variant, seed)
    y_all = F["tier_label"].to_numpy(dtype=int)
    X_all = F[cols].to_numpy(dtype=float)
    t0 = time.time()
    M = fit_models(X_all[tr], y_all[tr], X_all[va], y_all[va], seed)
    T = F[te].reset_index(drop=True)
    X, y = X_all[te], y_all[te]
    P = probs(M, X)
    res = {"seed": seed, "variant": variant, "n_features": len(cols),
           "n": {"train": int(tr.sum()), "val": int(va.sum()), "test": int(te.sum())},
           "tier_counts": {"train": np.bincount(y_all[tr], minlength=3).tolist(), "val": np.bincount(y_all[va], minlength=3).tolist(),
                           "test": y.tolist() and np.bincount(y, minlength=3).tolist()},
           "test_campaigns": int(T["campaign_id"].astype(str).replace("", np.nan).nunique()),
           "fit": {k: M[k] for k in ("xgb_cfg", "xgb_val_f1", "rf_val_f1", "xgb_trees", "t_xgb", "t_rf", "supervised_choice_by_train_py")}}
    preds = {}
    metrics = {}
    for name, Pm in P.items():
        preds[f"{name}|argmax"] = Pm.argmax(axis=1)
        preds[f"{name}|cost"] = cost_policy(Pm, C)
    for k, pr in preds.items():
        metrics[k] = prf(y, pr)
    for name, Pm in P.items():
        metrics[f"{name}|probs"] = prob_quality(y, Pm)
    res["metrics"] = metrics
    main = {k: v for k, v in preds.items() if k.endswith("cal|cost") or k.endswith("cal|argmax")}
    res["families"] = family_table(T, main)
    res["campaigns"] = campaign_table(T, main)
    cl = cluster_ids(T)
    res["clusters"] = {k: cluster_counts(y, preds[k], cl) for k in ("xgb_cal|cost", "rf_cal|cost", "xgb_cal|argmax", "rf_cal|argmax")}
    # test restricted to campaigns that do not straddle the temporal boundary (only meaningful for temporal-type cuts)
    if variant == "temporal":
        sd = straddlers(F, te)
        res["straddling_campaigns"] = sorted(sd)
        keep = ~np.isin(T["campaign_id"].astype(str).to_numpy(), list(sd))
        res["metrics_no_straddlers"] = {k: prf(y[keep], preds[k][keep]) for k in ("xgb_cal|cost", "rf_cal|cost", "xgb_cal|argmax", "rf_cal|argmax")}
        res["n_test_rows_dropped_straddlers"] = int((~keep).sum())
    # held-out family: all rows of it, any period (never in train/val). Also the part inside the test period only.
    fam_all = F["attack_family"].to_numpy()
    H = F[fam_all == HOLDOUT].reset_index(drop=True)
    if len(H):
        Ph = probs(M, H[cols].to_numpy(dtype=float))
        sp = temporal_split(F)["split"][fam_all == HOLDOUT]
        hc = H["campaign_id"].astype(str).to_numpy()
        hold = {"rows": int(len(H)), "campaigns": int(len(set(hc)))}
        for name in ("xgb_cal", "rf_cal", "xgb_raw", "rf_raw"):
            for pol, fn in (("cost", lambda p: cost_policy(p, C)), ("argmax", lambda p: p.argmax(axis=1))):
                pr = fn(Ph[name])
                hold[f"{name}|{pol}"] = {"row_detect": float((pr >= 1).mean()), "row_high": float((pr == 2).mean()),
                                         "campaign_detect": float(pd.Series(pr >= 1).groupby(hc).any().mean()),
                                         "campaign_high": float(pd.Series(pr == 2).groupby(hc).any().mean()),
                                         "per_campaign_detect": pd.Series(pr >= 1).groupby(hc).any().astype(int).to_dict()}
        res["holdout"] = hold
    # importances
    res["importance"] = {"cols": cols,
                         "xgb_gain": [float(v) for v in M["xgb"].feature_importances_],
                         "rf_impurity": [float(v) for v in M["rf"].feature_importances_]}
    if do_perm:
        res["perm_importance"] = permutation_importance(M, X, y, cols)
    res["seconds"] = time.time() - t0
    return res


def permutation_importance(M, X, y, cols, repeats: int = 3, seed: int = 0) -> dict:
    """Drop in macro-F1 (cost policy on calibrated probabilities) when one column is shuffled on the test set."""
    rng = np.random.default_rng(seed)
    out = {"cols": cols}
    for name in ("xgb_cal", "rf_cal"):
        base = f1_score(y, cost_policy(M[name].predict_proba(X), C).astype(int), average="macro", labels=[0, 1, 2])
        drops = []
        for j in range(len(cols)):
            d = []
            for _ in range(repeats):
                Xp = X.copy()
                Xp[:, j] = rng.permutation(Xp[:, j])
                d.append(base - f1_score(y, cost_policy(M[name].predict_proba(Xp), C), average="macro", labels=[0, 1, 2]))
            drops.append(float(np.mean(d)))
        out[name] = {"base_macro_f1": float(base), "drop": drops}
    return out


# ----------------------------------------------------------------------------- stages
def stage_run(a) -> None:
    os.makedirs(SCRATCH, exist_ok=True)
    for seed in a.seeds:
        t0 = time.time()
        F = get_features(seed)
        print(f"[seed {seed}] features {len(F):,} rows ({time.time() - t0:.0f}s)", flush=True)
        for v in a.variants:
            out = os.path.join(SCRATCH, f"res_{v}_seed{seed}.json")
            if os.path.exists(out) and not a.force:
                continue
            try:
                r = run_variant(seed, v, F, do_perm=(a.perm and v == "temporal" and seed in a.perm_seeds))
            except Exception as e:  # a split can leave a class out of validation
                print(f"[seed {seed}] {v}: FAILED {type(e).__name__}: {e}", flush=True)
                continue
            json.dump(r, open(out, "w"))
            m = r["metrics"]
            print(f"[seed {seed}] {v}: test {r['n']['test']:,} rows tiers {r['tier_counts']['test']} | "
                  f"macroF1 cost  xgb {m['xgb_cal|cost']['macro_f1']:.3f} rf {m['rf_cal|cost']['macro_f1']:.3f} | "
                  f"HighP xgb {m['xgb_cal|cost']['high_precision']:.3f} rf {m['rf_cal|cost']['high_precision']:.3f} | {r['seconds']:.0f}s", flush=True)


def stage_checks(a) -> None:
    from sklearn.neighbors import NearestNeighbors
    from sklearn.tree import DecisionTreeClassifier
    seed = 0
    F = get_features(seed)
    out = {"seed": seed}
    y = F["tier_label"].to_numpy(dtype=int)
    X = F[FEATURE_NAMES].to_numpy(dtype=float)
    fam = F["attack_family"].to_numpy()
    tr, va, te = split_masks(F, "temporal", seed)
    # 0. label columns are not features
    label_like = {"tier_label", "is_attack", "attack_family", "campaign_id"}
    out["label_columns_in_features"] = sorted(label_like & set(FEATURE_NAMES))

    # 1a. exact duplicates of feature vectors
    def keys(M):
        return pd.util.hash_array(np.ascontiguousarray(np.round(M, 9)).view("S%d" % (M.shape[1] * 8)).ravel())
    k_all = pd.util.hash_pandas_object(pd.DataFrame(np.round(X, 9)), index=False).to_numpy()
    k_tr = set(k_all[tr | va])
    ate = te & (y > 0)
    d_all = np.array([k in k_tr for k in k_all[te]])
    d_att = np.array([k in k_tr for k in k_all[ate]])
    # label agreement of duplicates (use the train label for that key)
    lab = {}
    for k, l in zip(k_all[tr | va], y[tr | va]):
        lab.setdefault(k, set()).add(int(l))
    out["exact_duplicates"] = {
        "test_rows": int(te.sum()), "test_rows_with_identical_feature_vector_in_train_or_val": int(d_all.sum()),
        "test_attack_rows": int(ate.sum()), "test_attack_rows_with_identical_vector_in_train_or_val": int(d_att.sum()),
        "dup_attack_rows_label_conflict": int(sum(1 for k in k_all[ate] if k in lab and len(lab[k]) > 1)),
        "train_rows_total_unique_vectors": int(len(set(k_all[tr]))), "train_rows": int(tr.sum()),
        "duplicate_test_attack_rows_by_family": {f: int(((fam[ate] == f) & d_att).sum()) for f in sorted(set(fam[ate]))},
    }
    # 1b. near-duplicates: nearest train neighbour in standardised space (all test attack rows + 5000 test normals)
    mu, sd = X[tr].mean(0), X[tr].std(0) + 1e-9
    Z = (X - mu) / sd
    rng = np.random.default_rng(0)
    norm_idx = rng.choice(np.flatnonzero(te & (y == 0)), size=5000, replace=False)
    q_idx = np.concatenate([np.flatnonzero(ate), norm_idx])
    nn = NearestNeighbors(n_neighbors=1, algorithm="kd_tree", n_jobs=4).fit(Z[tr])
    dist, ind = nn.kneighbors(Z[q_idx])
    tr_idx = np.flatnonzero(tr)
    nn_lab = y[tr_idx[ind[:, 0]]]
    d = dist[:, 0]
    isatt = y[q_idx] > 0
    # reference scale: same statistic for train rows against OTHER train rows is not computed; report quantiles
    out["near_duplicates"] = {
        "query_attack_rows": int(isatt.sum()), "query_normal_rows": int((~isatt).sum()),
        "attack_nn_dist_quantiles_q05_q25_q50_q75_q95": [float(np.quantile(d[isatt], q)) for q in (.05, .25, .5, .75, .95)],
        "normal_nn_dist_quantiles_q05_q25_q50_q75_q95": [float(np.quantile(d[~isatt], q)) for q in (.05, .25, .5, .75, .95)],
        "attack_rows_nn_dist_lt_0.05": int((d[isatt] < 0.05).sum()), "attack_rows_nn_dist_lt_0.5": int((d[isatt] < 0.5).sum()),
        "attack_rows_1nn_label_equals_true": float((nn_lab[isatt] == y[q_idx][isatt]).mean()),
        "attack_rows_1nn_label_equals_true_by_family": {f: float((nn_lab[isatt][fam[q_idx][isatt] == f] == y[q_idx][isatt][fam[q_idx][isatt] == f]).mean()) for f in sorted(set(fam[q_idx][isatt]))},
        "near_dup_by_family_lt_0.5": {f: int(((d[isatt] < 0.5) & (fam[q_idx][isatt] == f)).sum()) for f in sorted(set(fam[q_idx][isatt]))},
    }
    # 1c. is any single feature (or a depth-2 tree on one feature) enough to read the label?
    sf = {}
    mtr = tr & (fam != HOLDOUT)
    for j, name in enumerate(FEATURE_NAMES):
        t = DecisionTreeClassifier(max_depth=3, class_weight="balanced", random_state=0).fit(X[mtr][:, [j]], y[mtr])
        te2 = te & (fam != HOLDOUT)
        sf[name] = float(f1_score(y[te2], t.predict(X[te2][:, [j]]), average="macro", labels=[0, 1, 2]))
    out["single_feature_depth3_tree_test_macro_f1"] = dict(sorted(sf.items(), key=lambda kv: -kv[1]))
    # perfect separators on train: any feature value range that is exclusive to one tier
    excl = {}
    for j, name in enumerate(FEATURE_NAMES):
        xs = X[mtr][:, j]
        ranges = {t: (float(xs[y[mtr] == t].min()), float(xs[y[mtr] == t].max())) for t in range(3)}
        excl[name] = ranges
    out["feature_ranges_by_tier_train"] = excl
    # 1d. features use only the past: recompute with the event stream truncated and compare earlier rows
    recs = pd.DataFrame(Simulator(14, 120, seed).run())
    recs["ts"] = pd.to_datetime(recs["ts"], utc=True)
    cut = pd.Timestamp("2025-03-12 00:00:00", tz="UTC")
    Fcut = build_feature_table(recs[recs["ts"] <= cut])
    Ff = F.set_index(["entity", "ts"])
    Fc = Fcut.set_index(["entity", "ts"])
    common = Fc.index.intersection(Ff.index)
    diff = np.abs(Fc.loc[common, FEATURE_NAMES].to_numpy() - Ff.loc[common, FEATURE_NAMES].to_numpy())
    out["future_leak_truncation_test"] = {"cut": str(cut), "rows_compared": int(len(common)), "max_abs_diff_over_all_features": float(np.nanmax(diff)),
                                          "rows_with_any_diff": int((np.nanmax(diff, axis=1) > 1e-9).sum()),
                                          "n_rows_truncated_table": int(len(Fcut)), "n_rows_in_full_table_before_cut": int((F["ts"] <= cut).sum())}
    # 1e. campaign straddling the train/test boundary, and victims that appear in train as normal
    sp = temporal_split(F)["split"]
    camp = F["campaign_id"].astype(str).to_numpy()
    sd = straddlers(F, te)
    out["straddling_campaigns"] = {"n_test_campaigns": int(len(set(camp[te & (camp != "")]))), "n_straddling_train_or_val_into_test": int(len(sd)),
                                   "names": sorted(sd), "test_rows_in_them": int(np.isin(camp[te], list(sd)).sum()),
                                   "test_attack_rows": int((te & (y > 0)).sum())}
    ent = F["entity"].astype(str).to_numpy()
    te_att = te & (y > 0)
    seen = set(ent[tr])
    out["entity_overlap"] = {"test_attack_rows": int(te_att.sum()), "test_attack_rows_whose_entity_also_in_train": int(np.isin(ent[te_att], list(seen)).sum()),
                             "test_attack_entities": int(len(set(ent[te_att]))), "of_which_seen_in_train": int(len(set(ent[te_att]) & seen)),
                             "by_family_rows_entity_seen_in_train": {f: [int(((fam == f) & te_att & np.isin(ent, list(seen))).sum()), int(((fam == f) & te_att).sum())] for f in sorted(set(fam[te_att]))}}
    # 1f. test-period campaigns per tier (how much evidence is there at all?)
    tc = F[te & (camp != "")].groupby("campaign_id")["tier_label"].max()
    out["test_campaigns_per_tier"] = {TIERS[t]: int((tc == t).sum()) for t in range(3)}
    out["test_campaigns_per_family"] = F[te & (camp != "")].groupby("attack_family")["campaign_id"].nunique().to_dict()
    json.dump(out, open(os.path.join(SCRATCH, "checks.json"), "w"), indent=1)
    print(json.dumps({k: v for k, v in out.items() if k not in ("feature_ranges_by_tier_train",)}, indent=1)[:6000])


# ----------------------------------------------------------------------------- aggregation
T975 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262}


def mean_ci(v):
    v = np.asarray(v, dtype=float)
    v = v[~np.isnan(v)]
    n = len(v)
    if n == 0:
        return {"mean": None, "lo": None, "hi": None, "n": 0}
    m = float(v.mean())
    if n < 2:
        return {"mean": m, "lo": None, "hi": None, "n": n}
    h = T975.get(n - 1, 1.96) * float(v.std(ddof=1)) / np.sqrt(n)
    return {"mean": m, "lo": m - h, "hi": m + h, "n": n, "sd": float(v.std(ddof=1))}


def macro_f1_from_counts(cnt: np.ndarray) -> np.ndarray:
    """cnt (..., 9) true-major confusion counts -> macro-F1 (..., ), plus High precision, High recall."""
    cm = cnt.reshape(cnt.shape[:-1] + (3, 3)).astype(float)
    tp = np.einsum("...ii->...i", cm)
    pred = cm.sum(-2)
    true = cm.sum(-1)
    f1 = np.where(pred + true > 0, 2 * tp / np.maximum(pred + true, 1), 0.0)
    return f1.mean(-1), np.where(pred[..., 2] > 0, tp[..., 2] / np.maximum(pred[..., 2], 1), 0.0), np.where(true[..., 2] > 0, tp[..., 2] / np.maximum(true[..., 2], 1), 0.0)


def boot_diff(results: list[dict], pol: str, B: int = 2000, seed: int = 0) -> dict:
    """Cluster bootstrap (clusters = campaigns for attack rows, entities for normal rows), pooled over the given
    results; RF - XGBoost for macro-F1 / High precision / High recall."""
    cx, cr = [], []
    for r in results:
        a, b = r["clusters"][f"xgb_cal|{pol}"], r["clusters"][f"rf_cal|{pol}"]
        assert a["names"] == b["names"]
        cx.append(np.asarray(a["counts"]))
        cr.append(np.asarray(b["counts"]))
    cx, cr = np.vstack(cx), np.vstack(cr)
    n = len(cx)
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, n, size=(B, n))
    # sum over resampled clusters via multiplicity counts
    mult = np.zeros((B, n), dtype=np.float32)
    for b in range(B):
        mult[b] = np.bincount(idx[b], minlength=n)
    sx, sr = mult @ cx.astype(np.float32), mult @ cr.astype(np.float32)
    fx, px, rx = macro_f1_from_counts(sx)
    fr, pr, rr = macro_f1_from_counts(sr)
    f0x, p0x, r0x = macro_f1_from_counts(cx.sum(0))
    f0r, p0r, r0r = macro_f1_from_counts(cr.sum(0))

    def ci(d):
        return [float(np.quantile(d, 0.025)), float(np.quantile(d, 0.975))]
    return {"n_clusters": int(n),
            "macro_f1": {"xgb": float(f0x), "rf": float(f0r), "diff_rf_minus_xgb": float(f0r - f0x), "diff_ci95": ci(fr - fx), "xgb_ci95": ci(fx), "rf_ci95": ci(fr), "p_rf_le_xgb": float(((fr - fx) <= 0).mean())},
            "high_precision": {"xgb": float(p0x), "rf": float(p0r), "diff_rf_minus_xgb": float(p0r - p0x), "diff_ci95": ci(pr - px), "xgb_ci95": ci(px), "rf_ci95": ci(pr)},
            "high_recall": {"xgb": float(r0x), "rf": float(r0r), "diff_rf_minus_xgb": float(r0r - r0x), "diff_ci95": ci(rr - rx)}}


def boot_campaign_detection(results: list[dict], pol: str = "cost", B: int = 4000, seed: int = 1) -> dict:
    rows = []
    for r in results:
        for c in r["campaigns"]:
            rows.append((c["family"], c["tier"], c[f"xgb_cal|{pol}"]["detected"], c[f"rf_cal|{pol}"]["detected"],
                         c[f"xgb_cal|{pol}"]["high"], c[f"rf_cal|{pol}"]["high"], c[f"xgb_cal|{pol}"]["majority_correct"], c[f"rf_cal|{pol}"]["majority_correct"]))
    A = np.array([[r[2], r[3], r[4], r[5], r[6], r[7]] for r in rows], dtype=float)
    tier = np.array([r[1] for r in rows])
    rng = np.random.default_rng(seed)
    out = {"n_campaigns": int(len(A))}
    names = ["detected", "high_flagged", "majority_tier_correct"]
    for i, nm in enumerate(names):
        for sel_name, sel in (("all", np.ones(len(A), bool)), ("true_high", tier == 2), ("true_medium", tier == 1), ("true_low_attack", tier == 0)):
            x, rr = A[sel][:, 2 * i], A[sel][:, 2 * i + 1]
            if len(x) == 0:
                continue
            ds = []
            for _ in range(B):
                j = rng.integers(0, len(x), len(x))
                ds.append(rr[j].mean() - x[j].mean())
            out[f"{nm}|{sel_name}"] = {"n": int(len(x)), "xgb": float(x.mean()), "rf": float(rr.mean()), "diff_rf_minus_xgb": float(rr.mean() - x.mean()),
                                        "diff_ci95": [float(np.quantile(ds, .025)), float(np.quantile(ds, .975))]}
    return out


def present_macro_f1(cnt9) -> float:
    """Macro-F1 over the tiers that occur in the test set (a split with no Medium rows must not score 0 for Medium)."""
    cm = np.asarray(cnt9).sum(0).reshape(3, 3).astype(float)
    tp, pred, true = np.diag(cm), cm.sum(0), cm.sum(1)
    f = [2 * tp[i] / (pred[i] + true[i]) for i in range(3) if true[i] > 0]
    return float(np.mean(f))


def load_results(variant: str) -> list[dict]:
    out = []
    for s in range(64):
        p = os.path.join(SCRATCH, f"res_{variant}_seed{s}.json")
        if os.path.exists(p):
            r = json.load(open(p))
            for k in ("xgb_cal|cost", "rf_cal|cost", "xgb_cal|argmax", "rf_cal|argmax"):
                r["metrics"][k]["macro_f1_all3"] = r["metrics"][k]["macro_f1"]
                r["metrics"][k]["macro_f1"] = present_macro_f1(r["clusters"][k]["counts"])
            out.append(r)
    return out


def paired(results, key, metric, x="xgb_cal", r="rf_cal", pol="cost"):
    a = np.array([res["metrics"][f"{x}|{pol}"][metric] for res in results])
    b = np.array([res["metrics"][f"{r}|{pol}"][metric] for res in results])
    d = b - a
    ci = mean_ci(d)
    ci["rf_wins"], ci["xgb_wins"], ci["ties"] = int((d > 1e-12).sum()), int((d < -1e-12).sum()), int((np.abs(d) <= 1e-12).sum())
    return {"xgb": mean_ci(a), "rf": mean_ci(b), "diff_rf_minus_xgb": ci}


METRICS = ["macro_f1", "high_precision", "high_recall", "medium_precision", "medium_recall", "accuracy"]


def summarise_variant(results: list[dict]) -> dict:
    s = {"seeds": [r["seed"] for r in results], "n_seeds": len(results)}
    for pol in ("cost", "argmax"):
        s[pol] = {m: paired(results, "metrics", m, pol=pol) for m in METRICS}
    s["uncalibrated"] = {pol: {m: paired(results, "metrics", m, x="xgb_raw", r="rf_raw", pol=pol) for m in ("macro_f1", "high_precision", "high_recall")} for pol in ("cost", "argmax")}
    pq = {}
    for m in ("logloss", "ece", "brier", "ap_high", "ap_medium", "auc_high", "auc_medium"):
        a = np.array([r["metrics"]["xgb_cal|probs"].get(m, np.nan) for r in results])
        b = np.array([r["metrics"]["rf_cal|probs"].get(m, np.nan) for r in results])
        pq[m] = {"xgb": mean_ci(a), "rf": mean_ci(b), "diff_rf_minus_xgb": mean_ci(b - a)}
        a = np.array([r["metrics"]["xgb_raw|probs"].get(m, np.nan) for r in results])
        b = np.array([r["metrics"]["rf_raw|probs"].get(m, np.nan) for r in results])
        pq[m]["raw_xgb"], pq[m]["raw_rf"] = mean_ci(a), mean_ci(b)
    s["probability_quality"] = pq
    s["seed_values"] = [{"seed": r["seed"], "test_tiers": r["tier_counts"]["test"], "test_campaigns": r["test_campaigns"],
                         "xgb_macro_f1": r["metrics"]["xgb_cal|cost"]["macro_f1"], "rf_macro_f1": r["metrics"]["rf_cal|cost"]["macro_f1"],
                         "xgb_high_p": r["metrics"]["xgb_cal|cost"]["high_precision"], "rf_high_p": r["metrics"]["rf_cal|cost"]["high_precision"],
                         "xgb_high_r": r["metrics"]["xgb_cal|cost"]["high_recall"], "rf_high_r": r["metrics"]["rf_cal|cost"]["high_recall"],
                         "xgb_cfg": r["fit"]["xgb_cfg"], "val_f1_xgb": r["fit"]["xgb_val_f1"], "val_f1_rf": r["fit"]["rf_val_f1"],
                         "train_py_would_pick": r["fit"]["supervised_choice_by_train_py"]} for r in results]
    return s


def family_summary(results: list[dict], pol: str = "cost") -> dict:
    fams = sorted({f for r in results for f in r["families"]})
    out = {}
    for f in fams:
        e = {"campaigns_total": 0, "rows_total": 0}
        for k in ("xgb_cal", "rf_cal"):
            e[k] = {"det_campaigns": 0, "pred_counts": np.zeros(3, int)}
        for r in results:
            if f not in r["families"]:
                continue
            fe = r["families"][f]
            e["campaigns_total"] += fe["campaigns"]
            e["rows_total"] += fe["rows"]
            for k in ("xgb_cal", "rf_cal"):
                e[k]["pred_counts"] += np.array(fe[f"{k}|{pol}"]["pred_counts"])
                if f != "normal":
                    e[k]["det_campaigns"] += round(fe[f"{k}|{pol}"].get("campaign_detect", 0) * fe["campaigns"])
        for k in ("xgb_cal", "rf_cal"):
            e[k]["pred_counts"] = e[k]["pred_counts"].tolist()
        e["tier"] = next(r["families"][f]["tier"] for r in results if f in r["families"])
        out[f] = e
    return out


def holdout_summary(results: list[dict]) -> dict:
    out = {}
    for k in ("xgb_cal|cost", "rf_cal|cost", "xgb_cal|argmax", "rf_cal|argmax"):
        out[k] = {m: mean_ci([r["holdout"][k][m] for r in results if "holdout" in r]) for m in ("row_detect", "row_high", "campaign_detect", "campaign_high")}
    pc = {"xgb": [], "rf": []}
    for r in results:
        for who in ("xgb", "rf"):
            pc[who] += list(r["holdout"][f"{who}_cal|cost"]["per_campaign_detect"].values())
    out["pooled_campaign_detect"] = {w: float(np.mean(v)) for w, v in pc.items()} | {"n_campaigns": len(pc["xgb"])}
    return out


def importance_summary(results: list[dict]) -> dict:
    cols = results[0]["importance"]["cols"]
    xg = np.mean([r["importance"]["xgb_gain"] for r in results], 0)
    rf = np.mean([r["importance"]["rf_impurity"] for r in results], 0)
    out = {"xgb_gain": dict(sorted(zip(cols, map(float, xg)), key=lambda kv: -kv[1])),
           "rf_impurity": dict(sorted(zip(cols, map(float, rf)), key=lambda kv: -kv[1]))}
    perm = [r["perm_importance"] for r in results if "perm_importance" in r]
    if perm:
        for k in ("xgb_cal", "rf_cal"):
            d = np.mean([p[k]["drop"] for p in perm], 0)
            out[f"perm_drop_macro_f1_{k}"] = dict(sorted(zip(perm[0]["cols"], map(float, d)), key=lambda kv: -kv[1]))
            out[f"perm_base_{k}"] = float(np.mean([p[k]["base_macro_f1"] for p in perm]))
        out["perm_seeds"] = [r["seed"] for r in results if "perm_importance" in r]
    return out


def stage_aggregate(a) -> None:
    res = {}
    main = load_results("temporal")
    assert main, "run the temporal variant first"
    res["generated_with"] = {"seeds": [r["seed"] for r in main], "simulator": "14 days / 120 users", "holdout_family": HOLDOUT,
                             "models": "ml/train.py hyper-parameters; isotonic calibration on validation; cost policy ml/cost_matrix.py"}
    res["temporal"] = summarise_variant(main)
    res["temporal"]["campaign_bootstrap_pooled"] = {"cost": boot_diff(main, "cost"), "argmax": boot_diff(main, "argmax")}
    res["temporal"]["campaign_bootstrap_by_seed"] = [{"seed": r["seed"], **{pol: boot_diff([r], pol, B=1000, seed=r["seed"]) for pol in ("cost",)}} for r in main]
    res["temporal"]["campaign_detection"] = boot_campaign_detection(main)
    res["temporal"]["families"] = family_summary(main)
    res["temporal"]["holdout"] = holdout_summary(main)
    res["temporal"]["importance"] = importance_summary(main)
    # straddlers
    nos = {}
    for k in ("xgb_cal|cost", "rf_cal|cost", "xgb_cal|argmax", "rf_cal|argmax"):
        nos[k] = {m: mean_ci([r["metrics_no_straddlers"][k][m] for r in main]) for m in ("macro_f1", "high_precision", "high_recall")}
    res["temporal"]["without_boundary_straddling_campaigns"] = nos
    res["temporal"]["n_straddling_campaigns_per_seed"] = [len(r["straddling_campaigns"]) for r in main]
    for v in ("ud_temporal", "ud_random", "abl_no_ip", "abl_no_baseline", "abl_no_time"):
        rs = load_results(v)
        if not rs:
            continue
        s = summarise_variant(rs)
        s["campaign_bootstrap_pooled"] = {"cost": boot_diff(rs, "cost"), "argmax": boot_diff(rs, "argmax")}
        s["campaign_detection"] = boot_campaign_detection(rs)
        s["families"] = family_summary(rs)
        s["holdout"] = holdout_summary(rs)
        s["importance"] = importance_summary(rs)
        res[v] = s
    cp = os.path.join(SCRATCH, "checks.json")
    if os.path.exists(cp):
        res["checks"] = json.load(open(cp))
    # per-seed drill: seed 0 reproduces evaluation/REPORT.md?
    json.dump(res, open(os.path.join(EVAL_DIR, "rf_vs_xgb.json"), "w"), indent=1, default=float)
    open(os.path.join(SCRATCH, "numbers.md"), "w").write(write_markdown(res))
    print("wrote evaluation/rf_vs_xgb.json and scratch numbers.md (the verdict text of evaluation/RF_VS_XGB.md is added by hand)")


# ----------------------------------------------------------------------------- markdown (numbers only; verdict text is added by hand)
def f3(x):
    return "n/a" if x is None else f"{x:.3f}"


def ci_txt(d):
    if d is None or d.get("mean") is None:
        return "n/a"
    if d.get("lo") is None:
        return f"{d['mean']:.3f}"
    return f"{d['mean']:.3f} [{d['lo']:.3f}, {d['hi']:.3f}]"


def table_variant(s: dict, title: str) -> list[str]:
    out = [f"### {title} (seeds {s['seeds']})", "", "| Metric | Policy | XGBoost mean [95% CI] | RF mean [95% CI] | RF minus XGB mean [95% CI] | RF better / XGB better / tie (seeds) |", "|---|---|---|---|---|---|"]
    for pol in ("cost", "argmax"):
        for m in ("macro_f1", "high_precision", "high_recall", "medium_precision", "medium_recall"):
            d = s[pol][m]
            df = d["diff_rf_minus_xgb"]
            out.append(f"| {m} | {pol} | {ci_txt(d['xgb'])} | {ci_txt(d['rf'])} | {ci_txt(df)} | {df['rf_wins']} / {df['xgb_wins']} / {df['ties']} |")
    return out + [""]


def write_markdown(res: dict) -> str:
    t = res["temporal"]
    md = ["# RF vs XGBoost on the simulator: is the calibrated Random Forest really better?", "",
          f"Generated by `ml/experiments/rf_vs_xgb.py` (seeds {t['seeds']}; each seed is a new 14-day / 120-user simulation, a new model seed and the same train.py recipe). Synthetic data only.", ""]
    md += ["## 1. Main comparison: temporal 70/15/15 split, calibrated models, test period without the held-out family", ""]
    md += table_variant(t, "temporal")
    md += ["Per seed (cost policy, calibrated):", "", "| Seed | Test tiers L/M/H | Test campaigns | XGB macro-F1 | RF macro-F1 | XGB High P | RF High P | XGB High R | RF High R | XGB cfg | val F1 XGB / RF | train.py would pick |", "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for v in t["seed_values"]:
        md.append(f"| {v['seed']} | {'/'.join(map(str, v['test_tiers']))} | {v['test_campaigns']} | {v['xgb_macro_f1']:.3f} | {v['rf_macro_f1']:.3f} | {v['xgb_high_p']:.3f} | {v['rf_high_p']:.3f} | {v['xgb_high_r']:.3f} | {v['rf_high_r']:.3f} | {v['xgb_cfg']} | {v['val_f1_xgb']:.3f} / {v['val_f1_rf']:.3f} | {v['train_py_would_pick']} |")
    md += ["", "## 2. Campaign-level evidence", "", "Cluster bootstrap (2000 draws): the unit is a campaign (attack rows) or an entity (normal rows), resampled with all its rows, pooled over all seeds. Confusion counts are pooled over seeds, so these are pooled, not seed-averaged, figures.", "",
          "| Statistic | Policy | XGB | RF | RF minus XGB | 95% cluster-bootstrap CI of the difference |", "|---|---|---|---|---|---|"]
    for pol in ("cost", "argmax"):
        b = t["campaign_bootstrap_pooled"][pol]
        for m in ("macro_f1", "high_precision", "high_recall"):
            e = b[m]
            md.append(f"| {m} (pooled, {b['n_clusters']} clusters) | {pol} | {e['xgb']:.3f} | {e['rf']:.3f} | {e['diff_rf_minus_xgb']:+.3f} | [{e['diff_ci95'][0]:+.3f}, {e['diff_ci95'][1]:+.3f}] |")
    md += ["", "Per seed, cluster bootstrap of the single-seed difference (cost policy, 1000 draws):", "", "| Seed | clusters | macro-F1 XGB / RF | diff | 95% CI | High P diff | 95% CI |", "|---|---|---|---|---|---|---|"]
    for e in t["campaign_bootstrap_by_seed"]:
        b = e["cost"]
        md.append(f"| {e['seed']} | {b['n_clusters']} | {b['macro_f1']['xgb']:.3f} / {b['macro_f1']['rf']:.3f} | {b['macro_f1']['diff_rf_minus_xgb']:+.3f} | [{b['macro_f1']['diff_ci95'][0]:+.3f}, {b['macro_f1']['diff_ci95'][1]:+.3f}] | {b['high_precision']['diff_rf_minus_xgb']:+.3f} | [{b['high_precision']['diff_ci95'][0]:+.3f}, {b['high_precision']['diff_ci95'][1]:+.3f}] |")
    cd = t["campaign_detection"]
    md += ["", f"Campaign-level detection (a campaign counts as detected if any of its rows is predicted Medium or High; cost policy; {cd['n_campaigns']} campaigns pooled over seeds, bootstrap over campaigns):", "",
           "| Measure | Campaigns | XGB | RF | RF minus XGB | 95% CI |", "|---|---|---|---|---|---|"]
    for k, e in cd.items():
        if isinstance(e, dict):
            md.append(f"| {k} | {e['n']} | {e['xgb']:.3f} | {e['rf']:.3f} | {e['diff_rf_minus_xgb']:+.3f} | [{e['diff_ci95'][0]:+.3f}, {e['diff_ci95'][1]:+.3f}] |")
    md += ["", "Per attack family, pooled over seeds (cost policy). Predicted-tier counts are rows as [Low, Medium, High]; the true tier is in brackets.", "", "| Family (true tier) | Campaigns | Rows | XGB campaigns detected | RF campaigns detected | XGB predicted rows | RF predicted rows |", "|---|---|---|---|---|---|---|"]
    for f, e in t["families"].items():
        det = "" if f == "normal" else None
        md.append(f"| {f} ({e['tier']}) | {e['campaigns_total']} | {e['rows_total']:,} | {'-' if f == 'normal' else e['xgb_cal']['det_campaigns']} | {'-' if f == 'normal' else e['rf_cal']['det_campaigns']} | {e['xgb_cal']['pred_counts']} | {e['rf_cal']['pred_counts']} |")
    ho = t["holdout"]
    md += ["", f"## 3. Held-out family `{HOLDOUT}` (never in training or validation; all rows of the family, any period)", "",
           "| System | Row detection (>= Medium) | Row High | Campaign detection | Campaign flagged High |", "|---|---|---|---|---|"]
    for k in ("xgb_cal|cost", "rf_cal|cost", "xgb_cal|argmax", "rf_cal|argmax"):
        e = ho[k]
        md.append(f"| {k} | {ci_txt(e['row_detect'])} | {ci_txt(e['row_high'])} | {ci_txt(e['campaign_detect'])} | {ci_txt(e['campaign_high'])} |")
    md += ["", f"Pooled campaign detection of the unseen family: XGB {ho['pooled_campaign_detect']['xgb']:.3f}, RF {ho['pooled_campaign_detect']['rf']:.3f} ({ho['pooled_campaign_detect']['n_campaigns']} campaigns).", ""]
    pq = t["probability_quality"]
    md += ["## 4. Probability quality and where the difference comes from", "", "Probability metrics on the test period (mean [95% CI] over seeds). Lower is better for log-loss, ECE, Brier; higher for AP and AUC.", "",
           "| Metric | XGB calibrated | RF calibrated | RF minus XGB (calibrated) | XGB raw | RF raw |", "|---|---|---|---|---|---|"]
    for m in ("logloss", "ece", "brier", "ap_high", "ap_medium", "auc_high", "auc_medium"):
        e = pq[m]
        md.append(f"| {m} | {ci_txt(e['xgb'])} | {ci_txt(e['rf'])} | {ci_txt(e['diff_rf_minus_xgb'])} | {ci_txt(e['raw_xgb'])} | {ci_txt(e['raw_rf'])} |")
    md += ["", "Policy versus probabilities (macro-F1, mean over seeds): calibrated vs raw probabilities, argmax vs cost policy. All four cells use the same trained models.", "",
           "| Probabilities | Policy | XGB macro-F1 | RF macro-F1 | RF minus XGB | High P XGB | High P RF |", "|---|---|---|---|---|---|---|"]
    for pol in ("argmax", "cost"):
        e = t[pol]
        md.append(f"| calibrated | {pol} | {f3(e['macro_f1']['xgb']['mean'])} | {f3(e['macro_f1']['rf']['mean'])} | {ci_txt(e['macro_f1']['diff_rf_minus_xgb'])} | {f3(e['high_precision']['xgb']['mean'])} | {f3(e['high_precision']['rf']['mean'])} |")
    for pol in ("argmax", "cost"):
        e = t["uncalibrated"][pol]
        md.append(f"| raw (uncalibrated) | {pol} | {f3(e['macro_f1']['xgb']['mean'])} | {f3(e['macro_f1']['rf']['mean'])} | {ci_txt(e['macro_f1']['diff_rf_minus_xgb'])} | {f3(e['high_precision']['xgb']['mean'])} | {f3(e['high_precision']['rf']['mean'])} |")
    md += ["", "Test restricted to campaigns that do not straddle the train/val-to-test boundary (cost policy / argmax, calibrated):", "", "| System | macro-F1 | High P | High R |", "|---|---|---|---|"]
    for k, e in t["without_boundary_straddling_campaigns"].items():
        md.append(f"| {k} | {ci_txt(e['macro_f1'])} | {ci_txt(e['high_precision'])} | {ci_txt(e['high_recall'])} |")
    md += ["", f"Boundary-straddling test campaigns per seed: {t['n_straddling_campaigns_per_seed']}.", ""]
    md += ["## 5. Splits that remove user identity, and feature-group ablations", ""]
    for v, title in (("ud_temporal", "User-disjoint AND test after all training data (ud_temporal: units split 70/15/15; train = train units, train period; val = val units, pre-test; test = test units, last 30 % of time)"),
                     ("ud_random", "User-disjoint, any time (ud_random: units split 70/15/15 over the whole period)"),
                     ("abl_no_ip", "Temporal split, ip_reputation and is_internal_ip removed"),
                     ("abl_no_baseline", "Temporal split, the four per-entity 24 h baseline features removed (b24_*, ratio_*)"),
                     ("abl_no_time", "Temporal split, hour/weekend/off-shift features removed")):
        if v in res:
            md += table_variant(res[v], title)
            b = res[v]["campaign_bootstrap_pooled"]["cost"]
            md += [f"Pooled cluster bootstrap, cost policy: macro-F1 XGB {b['macro_f1']['xgb']:.3f}, RF {b['macro_f1']['rf']:.3f}, diff {b['macro_f1']['diff_rf_minus_xgb']:+.3f} CI [{b['macro_f1']['diff_ci95'][0]:+.3f}, {b['macro_f1']['diff_ci95'][1]:+.3f}]; test tier counts per seed: " + "; ".join(f"s{x['seed']} {x['test_tiers']}" for x in res[v]["seed_values"]), ""]
    imp = t["importance"]
    md += ["## 6. Feature importances (mean over seeds)", "", "| Rank | XGB gain | share | RF impurity | share |", "|---|---|---|---|---|"]
    xg, rf = list(imp["xgb_gain"].items()), list(imp["rf_impurity"].items())
    for i in range(10):
        md.append(f"| {i + 1} | {xg[i][0]} | {xg[i][1]:.3f} | {rf[i][0]} | {rf[i][1]:.3f} |")
    if "perm_drop_macro_f1_xgb_cal" in imp:
        md += ["", f"Permutation importance on the test period (drop in macro-F1 when one column is shuffled; seeds {imp['perm_seeds']}; baseline XGB {imp['perm_base_xgb_cal']:.3f}, RF {imp['perm_base_rf_cal']:.3f}):", "", "| Rank | XGB feature | drop | RF feature | drop |", "|---|---|---|---|---|"]
        px, pr = list(imp["perm_drop_macro_f1_xgb_cal"].items()), list(imp["perm_drop_macro_f1_rf_cal"].items())
        for i in range(8):
            md.append(f"| {i + 1} | {px[i][0]} | {px[i][1]:.3f} | {pr[i][0]} | {pr[i][1]:.3f} |")
    md.append("")
    ck = res.get("checks")
    if ck:
        md += ["## 7. Leakage checks (seed 0, temporal split)", ""]
        ed, nd = ck["exact_duplicates"], ck["near_duplicates"]
        md += [f"- Label columns among the features: {ck['label_columns_in_features'] or 'none'}.",
               f"- Exact duplicate feature vectors: {ed['test_rows_with_identical_feature_vector_in_train_or_val']} of {ed['test_rows']:,} test rows (attack rows: {ed['test_attack_rows_with_identical_vector_in_train_or_val']} of {ed['test_attack_rows']}) also occur in train/val.",
               f"- Near duplicates (nearest training row in standardised feature space): attack-row median distance {nd['attack_nn_dist_quantiles_q05_q25_q50_q75_q95'][2]:.2f} vs {nd['normal_nn_dist_quantiles_q05_q25_q50_q75_q95'][2]:.2f} for normal rows; attack rows closer than 0.5: {nd['attack_rows_nn_dist_lt_0.5']} of {nd['query_attack_rows']} ({nd['near_dup_by_family_lt_0.5']}); 1-NN label agreement on attack rows {nd['attack_rows_1nn_label_equals_true']:.3f}.",
               f"- Future information: features recomputed from the event stream cut at {ck['future_leak_truncation_test']['cut']} match the full-table features on all {ck['future_leak_truncation_test']['rows_compared']:,} earlier rows (max abs difference {ck['future_leak_truncation_test']['max_abs_diff_over_all_features']}).",
               f"- Campaigns that straddle the train/val-to-test boundary: {ck['straddling_campaigns']['n_straddling_train_or_val_into_test']} of {ck['straddling_campaigns']['n_test_campaigns']} test campaigns ({ck['straddling_campaigns']['test_rows_in_them']} test rows of {ck['straddling_campaigns']['test_attack_rows']} attack rows).",
               f"- Entities (user@ip) of test attack rows already present in training: {ck['entity_overlap']['test_attack_rows_whose_entity_also_in_train']} of {ck['entity_overlap']['test_attack_rows']} rows ({ck['entity_overlap']['by_family_rows_entity_seen_in_train']} as [seen, total] by family).",
               f"- Test campaigns per tier (seed 0): {ck['test_campaigns_per_tier']}; per family: {ck['test_campaigns_per_family']}.", "",
               "Best single-feature depth-3 trees (macro-F1 on test, seed 0): " + ", ".join(f"{k} {v:.3f}" for k, v in list(ck["single_feature_depth3_tree_test_macro_f1"].items())[:5]) + ".", ""]
    return "\n".join(md) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="stage", required=True)
    r = sub.add_parser("run")
    r.add_argument("--seeds", type=int, nargs="+", default=list(range(8)))
    r.add_argument("--variants", nargs="+", default=["temporal"])
    r.add_argument("--perm", action="store_true")
    r.add_argument("--perm-seeds", type=int, nargs="+", default=[0])
    r.add_argument("--force", action="store_true")
    sub.add_parser("checks")
    sub.add_parser("aggregate")
    a = ap.parse_args()
    {"run": stage_run, "checks": stage_checks, "aggregate": stage_aggregate}[a.stage](a)


if __name__ == "__main__":
    main()
