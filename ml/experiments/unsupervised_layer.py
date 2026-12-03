"""
unsupervised_layer.py - how much does the Isolation Forest add to the deployed tier decision, and can it count for more?

The deployed decision (ml/scoring_matrix.py) is: tier = max(supervised cost-policy tier, rule tier); then, for stream
events the supervised model calls Low, an Isolation Forest score above its 1 % validation threshold raises the event to
Medium ("dissent"). It never raises to High. This script replays that logic on the TEST period of the simulator
(including the attack family held out of training) for several variants and reports, per variant:

  * detection (Medium or higher, and High) per attack family: rows and campaigns, held-out family on its own;
  * false alarms on normal rows and on legitimate SESSIONS (entity sessions, gap 30 min), Medium+ and High.

Variants
  S0 supervised + rules (no unsupervised layer)
  S1 deployed: S0 + isolation-forest dissent at the 1 % threshold (Low -> Medium)
  S2 S1 with a stricter dissent threshold (0.5 %, 0.1 % of validation normals)
  S3 S1 + SUSTAINED anomaly: at least k flagged rows of the same entity in the last 15 minutes -> High
  S4 S3 but the escalation also needs the supervised tier >= Medium or a rule hit (a sensible conservative guard)

    python3 ml/experiments/unsupervised_layer.py
Writes evaluation/UNSUPERVISED_LAYER.md and evaluation/unsupervised_layer.json.
Everything is simulated; thresholds come from validation normals, never from test attacks.
"""
from __future__ import annotations

import json
import os
import sys

import numpy as np
import pandas as pd

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(_HERE))
for sub in ("", "ml", "core", "security"):
    p = os.path.join(_ROOT, sub) if sub else _ROOT
    if p not in sys.path:
        sys.path.insert(0, p)

from _paths import DATA_DIR, MODELS_DIR  # noqa: E402
from features import FEATURE_NAMES, legacy_eight  # noqa: E402
from model_integrity import verified_pickle_load  # noqa: E402
from rules import rule_tier  # noqa: E402
from safe_deception import sessionize  # noqa: E402


def cost_policy(P: np.ndarray, C: list) -> np.ndarray:
    return (P @ np.asarray(C)).argmin(axis=1)


def sustained(entity: np.ndarray, ts: pd.Series, flag: np.ndarray, minutes: int = 15) -> np.ndarray:
    """Number of flagged rows of the same entity in the last `minutes` (including this row)."""
    d = pd.DataFrame({"entity": entity, "ts": pd.to_datetime(ts, utc=True), "f": flag.astype(float), "i": np.arange(len(flag))})
    d = d.sort_values(["entity", "ts"])
    out = np.zeros(len(d))
    for _, g in d.groupby("entity", sort=False):
        s = pd.Series(g["f"].to_numpy(), index=g["ts"])
        out[g["i"].to_numpy()] = s.rolling(f"{minutes}min").sum().to_numpy()
    return out


def summarize(name: str, tier: np.ndarray, T: pd.DataFrame, sess: np.ndarray, holdout: str) -> dict:
    fam = T["attack_family"].to_numpy()
    camp = T["campaign_id"].to_numpy()
    res: dict = {"variant": name, "families": {}}
    for f in sorted(set(fam)):
        m = fam == f
        if f == "normal":
            continue
        med = tier[m] >= 1
        hi = tier[m] == 2
        c_med = pd.Series(med).groupby(camp[m]).any()
        c_hi = pd.Series(hi).groupby(camp[m]).any()
        res["families"][f] = {"rows": int(m.sum()), "row_medium_plus": float(med.mean()), "row_high": float(hi.mean()),
                              "campaigns": int(len(c_med)), "campaign_medium_plus": float(c_med.mean()),
                              "campaign_high": float(c_hi.mean())}
    nm = fam == "normal"
    res["normal_row_medium_plus"] = float((tier[nm] >= 1).mean())
    res["normal_row_high"] = float((tier[nm] == 2).mean())
    s = pd.DataFrame({"s": sess[nm], "t": tier[nm]}).groupby("s")["t"].max()
    res["legit_sessions"] = int(len(s))
    res["legit_session_medium_plus"] = float((s >= 1).mean())
    res["legit_session_high"] = float((s == 2).mean())
    att = ~nm
    res["attack_row_medium_plus"] = float((tier[att] >= 1).mean())
    res["attack_row_high"] = float((tier[att] == 2).mean())
    return res


def main() -> None:
    F = pd.read_csv(os.path.join(DATA_DIR, "features_sim.csv.gz"), compression="gzip")
    sp = pd.read_csv(os.path.join(DATA_DIR, "splits_sim.csv.gz"), compression="gzip")
    F["split"] = sp["split"].to_numpy()
    spec = json.load(open(os.path.join(MODELS_DIR, "feature_spec.json")))
    policy = json.load(open(os.path.join(MODELS_DIR, "decision_policy.json")))
    holdout = spec["holdout_family"]
    sup = verified_pickle_load(os.path.join(MODELS_DIR, policy["supervised_model"] + ".pkl"))
    iso = verified_pickle_load(os.path.join(MODELS_DIR, "iforest.pkl"))

    va = F[(F["split"] == "val") & (F["attack_family"] == "normal")]
    s_val = -iso["model"].score_samples(va[FEATURE_NAMES].to_numpy(dtype=float))
    T = F[F["split"] == "test"].reset_index(drop=True)
    X = T[FEATURE_NAMES].to_numpy(dtype=float)
    P = sup["model"].predict_proba(X)
    sup_tier = cost_policy(P, policy["cost_matrix"])
    rule = np.array([rule_tier(legacy_eight(dict(zip(FEATURE_NAMES, r)))) for r in X])
    s0 = np.maximum(sup_tier, rule)
    iso_s = -iso["model"].score_samples(X)
    sess = sessionize(T, entity_col="entity", ts_col="ts").to_numpy()

    thr = {f"{q}%": float(np.quantile(s_val, 1 - q / 100)) for q in (1.0, 0.5, 0.1)}
    variants = {"S0 supervised + rules": s0}
    flag1 = iso_s >= thr["1.0%"]
    s1 = np.where((s0 == 0) & flag1, 1, s0)
    variants["S1 deployed (dissent at 1 %)"] = s1
    for q in ("0.5%", "0.1%"):
        f = iso_s >= thr[q]
        variants[f"S2 dissent at {q}"] = np.where((s0 == 0) & f, 1, s0)
    for k in (3, 5, 10):
        run = sustained(T["entity"].to_numpy(), T["ts"], flag1)
        variants[f"S3 sustained >= {k} flags in 15 min -> High"] = np.where(run >= k, 2, s1)
        variants[f"S4 sustained >= {k} and (supervised or rule >= Medium) -> High"] = np.where((run >= k) & (s0 >= 1), 2, s1)

    # S5: one stray flag is noise; Medium needs at least m flags of the same entity in 15 minutes, and High needs
    # k flags plus support from the supervised model or a rule
    for q in ("1.0%", "0.5%"):
        f = iso_s >= thr[q]
        run = sustained(T["entity"].to_numpy(), T["ts"], f)
        for m_, k_ in ((2, 3), (3, 5)):
            med = np.where((s0 == 0) & (run >= m_), 1, s0)
            variants[f"S5 threshold {q}: Medium at >= {m_} flags, High at >= {k_} with support"] = np.where((run >= k_) & (s0 >= 1), 2, med)

    results = [summarize(n, t, T, sess, holdout) for n, t in variants.items()]
    out = {"holdout_family": holdout, "iforest_thresholds_from_validation_normals": thr, "n_test_rows": int(len(T)), "results": results}
    json.dump(out, open(os.path.join(_ROOT, "evaluation", "unsupervised_layer.json"), "w"), indent=2)

    md = ["# Unsupervised layer: what the Isolation Forest adds", "",
          f"**Simulated data.** Test period rows: {len(T):,}; held-out family (never seen in training): `{holdout}`. "
          "Thresholds come from validation normals. Variants are defined in `ml/experiments/unsupervised_layer.py`.", "",
          "## Overall", "",
          "| Variant | attack rows Medium+ | attack rows High | normal rows Medium+ | normal rows High | legit sessions Medium+ | legit sessions High |",
          "|---|---|---|---|---|---|---|"]
    for r in results:
        md.append(f"| {r['variant']} | {r['attack_row_medium_plus']:.3f} | {r['attack_row_high']:.3f} | {r['normal_row_medium_plus']:.4f} | "
                  f"{r['normal_row_high']:.4f} | {r['legit_session_medium_plus']:.3f} | {r['legit_session_high']:.3f} |")
    md += ["", "## Campaign-level detection by family (Medium+ / High)", ""]
    fams = sorted({f for r in results for f in r["families"]})
    md.append("| Variant | " + " | ".join(fams) + " |")
    md.append("|---|" + "---|" * len(fams))
    for r in results:
        cells = []
        for f in fams:
            e = r["families"].get(f)
            cells.append(f"{e['campaign_medium_plus']:.2f} / {e['campaign_high']:.2f} (n={e['campaigns']})" if e else "-")
        md.append(f"| {r['variant']} | " + " | ".join(cells) + " |")
    md += ["", "## How to read this", "",
           "- Rows are entity-minutes and consecutive rows of one campaign are not independent; campaign-level numbers rest on few campaigns per family.",
           "- A legitimate SESSION counts as a false alarm if any of its rows reaches the tier, so session rates are the ones an analyst feels.",
           "- Everything is simulated by the same author as the detectors; see the README's limitations."]
    open(os.path.join(_ROOT, "evaluation", "UNSUPERVISED_LAYER.md"), "w").write("\n".join(md) + "\n")
    print("\n".join(md))


if __name__ == "__main__":
    main()
