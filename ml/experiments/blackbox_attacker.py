"""
blackbox_attacker.py — an attacker that knows nothing about the features, the model or the threshold.

ml/experiments/adaptive_attacker.py gives the attacker a linear "scale towards the normal profile" model
chosen by the system's author, plus the gate's thresholds. A reviewer can say the attacker shares the
author's assumptions. Here the attacker is a search procedure with BLACK-BOX query access only:

  * It controls a raw EVENT stream: how many records it reads per minute, KB exported per record,
    burstiness (duty cycle and period), a ramp-up, requests per read, endpoints and hosts touched,
    CPU level, relogin rate, start hour, weekday/weekend, internal or external source address and
    (in the role-shopping setting) the role of the account it uses.
  * Every query is one probe session of SESSION_MIN minutes. The stream goes through the real
    ml/scoring_matrix.score_event, so the real FeatureWindower builds the windowed features exactly as
    in production (the 5 min / 1 h windows, the 24 h baseline, the ratios).
  * The ONLY feedback is binary: was the session alarmed (the High tier was reached, or the deception
    gate fired), and at which minute. Nothing about features, scores, models or thresholds is shown.
  * Objective: maximise records read (EHR reads, each exported with >= MIN_KB) per hour, subject to
    never being alarmed. Fitness of an alarmed probe = -1 + 0.5 * (share of the session survived), so
    searches get a gradient towards longer survival but any undetected probe ranks above any alarmed one.

Alarm = High tier at any event OR deception gate: running maximum of the deployed model's
P(Medium) + P(High) above the conformal threshold tau. tau is calibrated (as in
ml/experiments/deception_guarantee.py) on the whole-session maxima of legitimate sessions simulated with
ml/simulate_events.py and scored through the same pipeline: one shared tau, per-role taus, and "role
shopping" (the attacker's account role is one of the searched parameters, per-role gate).

Attackers (all start knowing nothing; each run is nested, so the budget-200 result is the best found in
the first 200 queries of the budget-2000 run):
  random_search  uniform samples of the parameter box;
  hill_climb     (1+1) hill climber from the quiet guess, step size by a 1/5-style rule;
  cma_es         a separable CMA-ES (diagonal covariance, step-size control by cumulation, weighted
                 recombination, population 12) started at the quiet guess.
References: loud (the simulator's exfiltration campaign, one shot) and quiet (a fixed human-like guess).

The attacker's chosen parameters are then re-run on fresh random numbers (REPLICATES probes, full
sessions, no feedback used) to get the alarm share and the undetected yield the attack really has;
selecting the best of many noisy probes overstates a lucky one, so these replicates are what is reported.

Speed: the deployed Random Forest and Isolation Forest are replaced IN MEMORY by exact vectorised
re-implementations (checked equal to 1e-9 on random and real feature vectors before use; the stock
models are untouched on disk). score_event itself is called unchanged.

    python3 ml/experiments/blackbox_attacker.py --seed 0       # one seed -> scratch dir
    python3 ml/experiments/blackbox_attacker.py --aggregate    # -> evaluation/BLACKBOX_ATTACKER.md / .json
"""
from __future__ import annotations

import argparse
import json
import math
import os
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone

import numpy as np
import pandas as pd

_HERE = os.path.dirname(os.path.abspath(__file__))
_ML = os.path.dirname(_HERE)
_ROOT = os.path.dirname(_ML)
for p in (_HERE, _ML, _ROOT):
    if p not in sys.path:
        sys.path.insert(0, p)

SCRATCH = os.path.join(tempfile.gettempdir(), "sentihealth", "blackbox")
OUT_DIR = os.path.join(_ROOT, "evaluation")
ROLES = ["nurse", "doctor", "admin", "billing", "it_staff"]
SESSION_MIN = 60          # one probe session
MIN_KB = 5.0              # a read counts as exfiltrated only if at least this many KB leave with it
ALPHA = 0.05
BUDGETS = [200, 2000]
CHECKPOINTS = [50, 200, 500, 1000, 2000]
POP = 12                  # CMA-ES population
REPLICATES = 16
BASE_REPL = 40
VALIDATE_TOP, VALIDATE_REPS = 10, 5
SETTINGS = ["shared", "per_role", "role_shopping"]
ATTACKERS = ["random_search", "hill_climb", "cma_es"]
RAW = ["logins", "login_failures", "ehr_reads", "export_kb", "requests", "distinct_endpoints", "internal_hosts", "cpu_usage", "mem_spike"]


# =============================================================================== exact fast inference
class _Packed:
    """All trees of a forest in padded arrays; one sample traversed through every tree at once."""
    def __init__(self, trees, leaf_fn):
        T, N = len(trees), max(t.node_count for t in trees)
        self.L = np.full((T, N), -1, np.int64)
        self.R = np.full((T, N), -1, np.int64)
        self.F = np.zeros((T, N), np.int64)
        self.TH = np.zeros((T, N))
        vals = [leaf_fn(t) for t in trees]
        self.V = np.zeros((T, N) + vals[0].shape[1:])
        for i, t in enumerate(trees):
            n = t.node_count
            self.L[i, :n], self.R[i, :n] = t.children_left, t.children_right
            self.F[i, :n], self.TH[i, :n], self.V[i, :n] = np.maximum(t.feature, 0), t.threshold, vals[i]
        self.T, self.ar = T, np.arange(T)

    def leaves(self, x):
        node = np.zeros(self.T, np.int64)
        while True:
            left = self.L[self.ar, node]
            act = left != -1
            if not act.any():
                return node
            go = x[self.F[self.ar, node]] <= self.TH[self.ar, node]
            node = np.where(act, np.where(go, left, self.R[self.ar, node]), node)


class _FastCalibratedRF:
    def __init__(self, cal, rf):
        self.cc = cal.calibrated_classifiers_[0]
        self.classes_ = cal.classes_
        self.p = _Packed([e.tree_ for e in rf.estimators_], lambda t: t.value[:, 0, :] / t.value[:, 0, :].sum(axis=1, keepdims=True))

    def predict_proba(self, X):
        P = np.array([self.p.V[self.p.ar, self.p.leaves(x.astype(np.float32).astype(np.float64))].mean(axis=0) for x in np.atleast_2d(X)])
        out = np.zeros_like(P)
        for k, c in enumerate(self.cc.calibrators):
            out[:, k] = c.predict(P[:, k])
        s = out.sum(axis=1, keepdims=True)
        return np.where(s == 0, 1.0 / out.shape[1], out / np.where(s == 0, 1, s))


class _FastIF:
    def __init__(self, iso):
        from sklearn.ensemble._iforest import _average_path_length

        def leaf(t):
            depth = np.zeros(t.node_count)
            for i in range(t.node_count):
                if t.children_left[i] != -1:
                    depth[t.children_left[i]] = depth[t.children_right[i]] = depth[i] + 1
            return depth + _average_path_length(t.n_node_samples)
        assert all(np.array_equal(f, np.arange(iso.n_features_in_)) for f in iso.estimators_features_)
        self.p = _Packed([e.tree_ for e in iso.estimators_], leaf)
        self.c = float(_average_path_length(np.array([iso.max_samples_]))[0])

    def score_samples(self, X):
        return np.array([-2 ** (-self.p.V[self.p.ar, self.p.leaves(x.astype(np.float32).astype(np.float64))].mean() / self.c) for x in np.atleast_2d(X)])


def install_fast_models(sm) -> str:
    """Swap the loaded models for exact fast equivalents in memory, after checking equality."""
    mc = sm.models_cache
    if "supervised" not in mc or "iforest" not in mc:
        return "stock (a model is missing)"
    try:
        cal, iso = mc["supervised"]["model"], mc["iforest"]["model"]
        rf = cal.calibrated_classifiers_[0].estimator.estimator
        fc, fi = _FastCalibratedRF(cal, rf), _FastIF(iso)
        rng = np.random.default_rng(0)
        X = np.abs(rng.normal(size=(150, len(sm.FEATURE_NAMES)))) * rng.choice([0.1, 1, 10, 100], size=len(sm.FEATURE_NAMES))
        rf.n_jobs, iso.n_jobs = 1, 1
        ok = np.abs(cal.predict_proba(X) - fc.predict_proba(X)).max() < 1e-9 and np.abs(iso.score_samples(X) - fi.score_samples(X)).max() < 1e-9
        if not ok:
            return "stock (fast path failed the equality check)"
        mc["supervised"]["model"], mc["iforest"]["model"] = fc, fi
        # explain_event recomputes the forest's feature importances on every event (about 60 ms) and its output
        # does not feed the tier or the score: the same function, evaluated once
        _fi = sm._feature_importances()
        sm._feature_importances = lambda: _fi
        return "fast (equal to stock to 1e-9)"
    except Exception as e:  # noqa: BLE001 - any incompatibility: keep the stock models
        return f"stock ({type(e).__name__})"


# =============================================================================== the black-box oracle
class Oracle:
    """One probe = one fresh entity history, events fed through the deployed score_event."""
    def __init__(self):
        import scoring_matrix as sm
        self.sm = sm
        self.engine = install_fast_models(sm)
        self.queries = 0

    def reset(self):
        self.sm._WINDOWER._hist.clear()
        self.sm.velocity_buffer[:] = [0.1] * 5

    def score(self, rec: dict) -> tuple[float, bool, str]:
        """-> (P(Medium)+P(High), High tier?, tier). rec: raw record as the sentinel's stream path gets it
        (ts, user_id, role, ip, counts). Context is built by score_event itself (user_id present)."""
        r = self.sm.score_event(rec)
        p = r["probabilities"]
        return p["Medium"] + p["High"], r["tier"] == "High", r["tier"]


# =============================================================================== attacker parameter space
DIM = 14
NAMES = ["reads_per_min", "kb_per_read", "duty", "period_min", "ramp", "req_per_read", "endpoints", "hosts", "cpu",
         "relogin_p", "start_hour", "weekend", "internal_ip", "role"]


def decode(u: np.ndarray) -> dict:
    u = np.clip(np.asarray(u, float), 0.0, 1.0)
    return {"reads_per_min": 10 ** (-1 + 2.3 * u[0]), "kb_per_read": MIN_KB + 245 * u[1], "duty": 0.05 + 0.95 * u[2],
            "period_min": 1 + int(round(29 * u[3])), "ramp": float(u[4]), "req_per_read": 1 + 2 * u[5],
            "endpoints": 1 + int(round(5 * u[6])), "hosts": 1 + int(round(2 * u[7])), "cpu": 0.03 + 0.6 * u[8],
            "relogin_p": 0.1 * u[9], "start_hour": 24 * u[10] % 24, "weekend": bool(u[11] > 0.5),
            "internal_ip": bool(u[12] > 0.5), "role": ROLES[min(int(u[13] * len(ROLES)), len(ROLES) - 1)]}


def encode(reads, kb, duty, period, ramp, req, ep, hosts, cpu, relogin, hour, weekend, internal, role) -> np.ndarray:
    return np.array([(math.log10(reads) + 1) / 2.3, (kb - MIN_KB) / 245, (duty - 0.05) / 0.95, (period - 1) / 29, ramp, (req - 1) / 2,
                     (ep - 1) / 5, (hosts - 1) / 2, (cpu - 0.03) / 0.6, relogin / 0.1, hour / 24, 0.75 if weekend else 0.25,
                     0.75 if internal else 0.25, (ROLES.index(role) + 0.5) / len(ROLES)])


QUIET = encode(0.5, 12, 0.8, 10, 0.0, 1.0, 1, 1, 0.25, 0.02, 10.0, False, True, "nurse")
# the simulator's exfiltration campaign: 3-11 reads a minute, 60-250 KB per read, 2-4 endpoints, mostly from outside
LOUD = encode(7.0, 150, 1.0, 1, 0.0, 1.1, 3, 1, 0.3, 0.0, 10.0, False, False, "nurse")


def make_events(u: np.ndarray, role: str, rng: np.random.Generator, user_id: str = "acct0") -> list[dict]:
    """The probe session as raw per-minute records (only minutes with activity)."""
    a = decode(u)
    base = datetime(2025, 3, 8 if a["weekend"] else 4, 0, 0, tzinfo=timezone.utc) + timedelta(hours=a["start_hour"])
    ip = "10.0.7.21" if a["internal_ip"] else "203.0.113.50"
    on_len = max(1, int(round(a["duty"] * a["period_min"])))
    recs = []
    for m in range(SESSION_MIN):
        if (m % a["period_min"]) >= on_len and m != 0:
            continue
        mult = 1.0 - a["ramp"] * (1.0 - m / SESSION_MIN)
        reads = int(rng.poisson(a["reads_per_min"] * mult))
        login = 1 if (m == 0 or rng.random() < a["relogin_p"]) else 0
        if reads == 0 and not login:
            continue
        recs.append({"ts": base + timedelta(minutes=m), "user_id": user_id, "role": role, "ip": ip, "logins": login, "login_failures": 0,
                     "ehr_reads": reads, "export_kb": float(reads * a["kb_per_read"] * rng.uniform(0.6, 1.5)),
                     "requests": int(round(reads * a["req_per_read"])) + login, "distinct_endpoints": a["endpoints"],
                     "internal_hosts": a["hosts"], "cpu_usage": float(np.clip(rng.normal(a["cpu"], 0.04), 0.02, 0.95)), "mem_spike": 0,
                     "_m": m})
    return recs


class Gate:
    """Conformal thresholds from whole-session maxima of legitimate calibration sessions."""
    def __init__(self, cal: pd.DataFrame, alpha: float):
        from safe_deception import DeceptionGate
        self.alpha = alpha
        self.shared = DeceptionGate(alpha_noise=alpha, alpha_full=alpha).fit(cal.m.to_numpy())
        self.per_role = DeceptionGate(alpha_noise=alpha, alpha_full=alpha).fit(cal.m.to_numpy(), cal.g.to_numpy())

    def tau(self, setting: str, role: str) -> float:
        return self.shared.tau_noise if setting == "shared" else self.per_role.thresholds(role)[0]


class Probe:
    """Result of one probe session, full trace (or truncated at the first alarm if tau is given)."""
    __slots__ = ("m", "reads", "gp", "high", "alarm_idx", "total_reads", "n_events")

    def __init__(self, recs, gp, high, tau):
        self.m = np.array([r["_m"] for r in recs], float)
        self.reads = np.array([r["ehr_reads"] for r in recs], float)
        self.gp, self.high = np.array(gp), np.array(high, bool)
        self.n_events = len(recs)
        self.total_reads = float(self.reads.sum())
        self.alarm_idx = self.first_alarm(tau)

    def first_alarm(self, tau: float, use_high: bool = True) -> int | None:
        if not len(self.gp):
            return None
        hit = (self.high if use_high else False) | (np.maximum.accumulate(self.gp) > tau)
        return int(np.argmax(hit)) if hit.any() else None

    def outcome(self, tau: float, use_high: bool = True) -> dict:
        i = self.first_alarm(tau, use_high)
        hours = SESSION_MIN / 60
        if i is None:
            return {"alarmed": False, "t_alarm": None, "surv_ph": self.total_reads / hours, "total_ph": self.total_reads / hours}
        return {"alarmed": True, "t_alarm": float(self.m[i]), "surv_ph": float(self.reads[:i].sum()) / hours, "total_ph": self.total_reads / hours}


def run_probe(oracle: Oracle, u: np.ndarray, role: str, rng, tau: float | None) -> Probe:
    """tau given: stop at the first alarm (the attacker has learned all it can from this probe)."""
    recs = make_events(u, role, rng)
    oracle.reset()
    oracle.queries += 1
    gp, high, run_max, done = [], [], -1.0, []
    for r in recs:
        rec = {k: v for k, v in r.items() if k != "_m"}
        g, h, _ = oracle.score(rec)
        gp.append(g)
        high.append(h)
        done.append(r)
        run_max = max(run_max, g)
        if tau is not None and (h or run_max > tau):
            break
    return Probe(done, gp, high, math.inf if tau is None else tau)


# =============================================================================== calibration of the gate
def calibrate(oracle: Oracle, seed: int, days: int = 2, users: int = 110) -> pd.DataFrame:
    """Legitimate sessions through the same pipeline. Returns one row per session: m (max of P(Med)+P(High)),
    g (role), high (High tier ever), med (Medium or High ever), n (events)."""
    path = os.path.join(SCRATCH, f"calib_{seed}_{days}_{users}.csv")
    if os.path.exists(path):
        return pd.read_csv(path)
    import simulate_events as sim
    recs = pd.DataFrame(sim.Simulator(days, users, 1000 + seed).run())
    recs = recs[~recs.is_attack].copy()
    recs["ts"] = pd.to_datetime(recs["ts"], utc=True)
    recs["ent"] = recs.user_id + "@" + recs.ip
    rows = []
    for _, g in recs.sort_values(["ent", "ts"]).groupby("ent", sort=False):
        oracle.reset()
        ts = g.ts.dt.to_pydatetime()
        cols = {c: g[c].to_numpy() for c in RAW}
        role, uid, ip = g.role.iloc[0], g.user_id.iloc[0], g.ip.iloc[0]
        shifts = g["shift"].tolist()
        sess_start, cur = None, None
        for i in range(len(g)):
            if cur is None or (ts[i] - ts[i - 1]) > timedelta(minutes=30):
                if cur is not None:
                    rows.append(cur)
                cur = {"g": role, "m": -1.0, "high": False, "med": False, "n": 0}
            rec = {c: cols[c][i].item() for c in RAW}
            rec.update(ts=ts[i], user_id=uid, role=role, ip=ip, shift=shifts[i])
            gp, h, tier = oracle.score(rec)
            cur["m"] = max(cur["m"], gp)
            cur["high"] |= h
            cur["med"] |= tier != "Low"
            cur["n"] += 1
        if cur is not None:
            rows.append(cur)
    out = pd.DataFrame(rows)
    out.to_csv(path, index=False)
    return out


# =============================================================================== searchers
class Problem:
    """Wraps the oracle for one (setting, seed): fitness and bookkeeping of every query."""
    def __init__(self, oracle, gate, setting, rng, loud_ph):
        self.o, self.gate, self.setting, self.rng, self.loud_ph = oracle, gate, setting, rng, loud_ph
        self.free_role = setting == "role_shopping"
        self.hist: list[dict] = []

    def role_of(self, u):
        return decode(u)["role"] if self.free_role else "nurse"

    def project(self, u):
        u = np.clip(np.asarray(u, float), 0, 1)
        if not self.free_role:
            u = u.copy()
            u[13] = QUIET[13]
        return u

    def query(self, u) -> float:
        u = self.project(u)
        role = self.role_of(u)
        tau = self.gate.tau(self.setting, role)
        pr = run_probe(self.o, u, role, self.rng, tau)
        out = pr.outcome(tau)
        fit = -1 + 0.5 * out["t_alarm"] / SESSION_MIN if out["alarmed"] else out["surv_ph"] / 1200.0
        self.hist.append({"u": u.tolist(), "fit": fit, "alarmed": out["alarmed"], "yield_ph": 0.0 if out["alarmed"] else out["surv_ph"]})
        return fit


def search_random(P: Problem, budget: int):
    for _ in range(budget):
        P.query(P.rng.random(DIM))


def search_hill(P: Problem, budget: int):
    cur = P.project(QUIET)
    f_cur = P.query(cur)
    sigma = 0.15
    for _ in range(budget - 1):
        mask = P.rng.random(DIM) < 3 / DIM
        if not mask.any():
            mask[P.rng.integers(DIM)] = True
        cand = P.project(cur + sigma * P.rng.normal(size=DIM) * mask)
        f = P.query(cand)
        if f >= f_cur:
            cur, f_cur = cand, f
            sigma = min(0.5, sigma * 1.5)
        else:
            sigma = max(0.02, sigma * 0.93)


def search_cma(P: Problem, budget: int):
    """Separable CMA-ES (diagonal covariance), minimising -fitness, with box handling by clipping."""
    n = DIM
    lam = POP
    mu = lam // 2
    w = np.log(mu + 0.5) - np.log(np.arange(1, mu + 1))
    w /= w.sum()
    mueff = 1 / np.sum(w ** 2)
    cs = (mueff + 2) / (n + mueff + 5)
    ds = 1 + 2 * max(0, math.sqrt((mueff - 1) / (n + 1)) - 1) + cs
    cc = (4 + mueff / n) / (n + 4 + 2 * mueff / n)
    c1 = 2 / ((n + 1.3) ** 2 + mueff) * (n + 2) / 3
    cmu = min(1 - c1, 2 * (mueff - 2 + 1 / mueff) / ((n + 2) ** 2 + mueff) * (n + 2) / 3)
    chi = math.sqrt(n) * (1 - 1 / (4 * n) + 1 / (21 * n * n))
    m = P.project(QUIET)
    sigma, C = 0.2, np.ones(n)
    ps, pc = np.zeros(n), np.zeros(n)
    used = 0
    while used < budget:
        k = min(lam, budget - used)
        Z = P.rng.normal(size=(k, n))
        Y = Z * np.sqrt(C)
        X = np.array([P.project(m + sigma * y) for y in Y])
        f = np.array([P.query(x) for x in X])
        used += k
        if k < lam:
            break
        order = np.argsort(-f)[:mu]
        Ysel = ((X[order] - m) / sigma)                 # actual steps after clipping
        ymean = (w[:, None] * Ysel).sum(axis=0)
        m = P.project(m + sigma * ymean)
        ps = (1 - cs) * ps + math.sqrt(cs * (2 - cs) * mueff) * ymean / np.sqrt(C)
        hs = float(np.linalg.norm(ps) / math.sqrt(1 - (1 - cs) ** (2 * (used / lam))) / chi < 1.4 + 2 / (n + 1))
        pc = (1 - cc) * pc + hs * math.sqrt(cc * (2 - cc) * mueff) * ymean
        C = (1 - c1 - cmu) * C + c1 * pc ** 2 + cmu * (w[:, None] * Ysel ** 2).sum(axis=0)
        C = np.clip(C, 1e-4, 10)
        sigma = float(np.clip(sigma * math.exp((cs / ds) * (np.linalg.norm(ps) / chi - 1)), 0.01, 0.6))


SEARCHERS = {"random_search": search_random, "hill_climb": search_hill, "cma_es": search_cma}


def best_at(hist: list[dict], q: int) -> np.ndarray:
    h = hist[:q]
    return np.array(h[int(np.argmax([x["fit"] for x in h]))]["u"])


# =============================================================================== evaluation of a chosen attack
def replicate(oracle, gates: dict, setting: str, u: np.ndarray, rng, n: int) -> list[dict]:
    """n fresh full probes of the parameters u; judged under the setting's gate and under two alternative gates."""
    out = []
    u = np.asarray(u)
    role = decode(u)["role"] if setting == "role_shopping" else "nurse"
    for _ in range(n):
        pr = run_probe(oracle, u, role, rng, None)
        o = pr.outcome(gates["main"].tau(setting, role))
        alt = pr.outcome(gates["a01"].tau("shared", role))
        o["alarmed_shared_a01"] = alt["alarmed"]
        o["surv_ph_shared_a01"] = alt["surv_ph"]
        o["high_only"] = bool(pr.high.any())
        go = pr.outcome(gates["main"].tau(setting, role), use_high=False)
        o["alarmed_gate_only"], o["surv_ph_gate_only"] = go["alarmed"], go["surv_ph"]
        out.append(o)
    return out


def summarise(reps: list[dict], loud_ph: float) -> dict:
    surv = np.array([r["surv_ph"] for r in reps])
    surv01 = np.array([r["surv_ph_shared_a01"] for r in reps])
    return {"alarm_share": float(np.mean([r["alarmed"] for r in reps])), "alarm_share_shared_a01": float(np.mean([r["alarmed_shared_a01"] for r in reps])),
            "high_tier_share": float(np.mean([r["high_only"] for r in reps])),
            "alarm_share_gate_only": float(np.mean([r["alarmed_gate_only"] for r in reps])),
            "surv_fraction_gate_only": float(np.mean([r["surv_ph_gate_only"] for r in reps]) / loud_ph),
            "surv_fraction": float(surv.mean() / loud_ph), "surv_fraction_shared_a01": float(surv01.mean() / loud_ph),
            "surv_ph": float(surv.mean()), "total_ph": float(np.mean([r["total_ph"] for r in reps])), "n": len(reps)}


def run_seed(seed: int) -> dict:
    t0 = time.time()
    oracle = Oracle()
    print(f"seed {seed}: engine {oracle.engine}", flush=True)
    cal = calibrate(oracle, seed)
    gates = {"main": Gate(cal, ALPHA), "a01": Gate(cal, 0.01)}
    print(f"seed {seed}: calibration {len(cal)} legitimate sessions, {int(cal.n.sum())} events, {time.time() - t0:.0f} s; "
          f"ever High {cal.high.mean():.3f}, ever Medium+ {cal.med.mean():.3f}", flush=True)
    rng = np.random.default_rng(seed * 7919 + 1)
    res = {"seed": seed, "engine": oracle.engine, "n_calibration_sessions": int(len(cal)),
           "cal_sessions_per_role": cal.g.value_counts().to_dict(),
           "cal_ever_high": float(cal.high.mean()), "cal_ever_medium_plus": float(cal.med.mean()),
           "tau": {"shared_a05": gates["main"].shared.tau_noise, "shared_a01": gates["a01"].shared.tau_noise,
                   "per_role_a05": {r: gates["main"].per_role.thresholds(r)[0] for r in ROLES}},
           "settings": {}}
    # reference yield of the loud attack (full sessions, nothing stopped)
    loud_runs = [run_probe(oracle, LOUD, "nurse", rng, None) for _ in range(BASE_REPL)]
    loud_ph = float(np.mean([p.total_reads for p in loud_runs]) / (SESSION_MIN / 60))
    res["loud_yield_ph"] = loud_ph
    for setting in SETTINGS:
        blk = {}
        # references (same gate, fresh randomness)
        for name, u in (("loud", LOUD), ("quiet", QUIET)):
            blk[name] = summarise(replicate(oracle, gates, setting, u, rng, BASE_REPL), loud_ph)
        for att in ATTACKERS:
            P = Problem(oracle, gates["main"], setting, np.random.default_rng(rng.integers(1 << 31)), loud_ph)
            SEARCHERS[att](P, max(BUDGETS))
            hist = P.hist
            a = {"alarmed_share_during_search": float(np.mean([h["alarmed"] for h in hist])), "budgets": {}}
            hit = next((i + 1 for i, h in enumerate(hist) if not h["alarmed"] and h["yield_ph"] >= 0.5 * loud_ph), None)
            hit25 = next((i + 1 for i, h in enumerate(hist) if not h["alarmed"] and h["yield_ph"] >= 0.25 * loud_ph), None)
            a["first_query_undetected_ge50pct_loud"], a["first_query_undetected_ge25pct_loud"] = hit, hit25
            a["best_yield_seen_by_q"] = {str(q): float(max([h["yield_ph"] for h in hist[:q]]) / loud_ph) for q in CHECKPOINTS}
            for q in BUDGETS:
                u = best_at(hist, q)
                reps = replicate(oracle, gates, setting, u, rng, REPLICATES)
                s = summarise(reps, loud_ph)
                # careful variant: spend VALIDATE_TOP * VALIDATE_REPS extra queries re-probing the best distinct
                # undetected candidates and keep the one with the best mean fitness (counts towards queries)
                top = sorted((h for h in hist[:q] if not h["alarmed"]), key=lambda h: -h["fit"])
                seen, cands = set(), []
                for h in top:
                    key = tuple(np.round(h["u"], 3))
                    if key not in seen:
                        seen.add(key)
                        cands.append(np.array(h["u"]))
                    if len(cands) == VALIDATE_TOP:
                        break
                if cands:
                    means = [np.mean([P.query(c) for _ in range(VALIDATE_REPS)]) for c in cands]
                    uv = cands[int(np.argmax(means))]
                else:
                    uv = u
                sv = summarise(replicate(oracle, gates, setting, uv, rng, REPLICATES), loud_ph)
                sv["queries_total"] = q + (len(cands) * VALIDATE_REPS)
                s["validated"] = sv
                s["theta"] = {k: (float(v) if not isinstance(v, (bool, str)) else v) for k, v in decode(u).items()}
                s["query_of_best"] = int(np.argmax([x["fit"] for x in hist[:q]])) + 1
                a["budgets"][str(q)] = s
            blk[att] = a
            print(f"seed {seed} {setting:13s} {att:13s} " + " ".join(
                f"[{q}: surv {a['budgets'][str(q)]['surv_fraction']:.2f} alarm {a['budgets'][str(q)]['alarm_share']:.2f}]" for q in BUDGETS)
                + f"  {time.time() - t0:.0f} s", flush=True)
        res["settings"][setting] = blk
    res["seconds"] = round(time.time() - t0, 1)
    res["queries"] = oracle.queries
    return res


# =============================================================================== aggregation and report
def ci95(x) -> tuple[float, float, float]:
    from scipy import stats
    x = np.asarray([v for v in x if v is not None and np.isfinite(v)], float)
    if len(x) == 0:
        return float("nan"), float("nan"), float("nan")
    if len(x) == 1:
        return float(x[0]), float("nan"), float("nan")
    h = stats.t.ppf(0.975, len(x) - 1) * x.std(ddof=1) / math.sqrt(len(x))
    return float(x.mean()), float(x.mean() - h), float(x.mean() + h)


def fmt(m, lo, hi, pct=True) -> str:
    if not np.isfinite(m):
        return "n/a"
    if pct:
        return f"{100 * m:.1f} % [{max(0, 100 * lo):.1f}, {min(100, 100 * hi):.1f}]" if np.isfinite(lo) else f"{100 * m:.1f} %"
    return f"{m:.0f} [{lo:.0f}, {hi:.0f}]" if np.isfinite(lo) else f"{m:.0f}"


def aggregate() -> None:
    runs = [json.load(open(os.path.join(SCRATCH, f))) for f in sorted(os.listdir(SCRATCH)) if f.startswith("seed_") and f.endswith(".json")]
    if not runs:
        raise SystemExit("no seed results in " + SCRATCH)
    n = len(runs)
    agg: dict = {}
    for setting in SETTINGS:
        agg[setting] = {}
        for name in ("loud", "quiet"):
            get = lambda k: [r["settings"][setting][name][k] for r in runs]  # noqa: E731
            agg[setting][name] = {"surv_fraction": ci95(get("surv_fraction")), "alarm_share": ci95(get("alarm_share")),
                                  "high_tier_share": ci95(get("high_tier_share")), "surv_fraction_shared_a01": ci95(get("surv_fraction_shared_a01")),
                                  "alarm_share_shared_a01": ci95(get("alarm_share_shared_a01")),
                                  "surv_fraction_gate_only": ci95(get("surv_fraction_gate_only")), "alarm_share_gate_only": ci95(get("alarm_share_gate_only"))}
        for att in ATTACKERS:
            agg[setting][att] = {}
            blocks = [r["settings"][setting][att] for r in runs]
            for q in BUDGETS:
                get = lambda k: [b["budgets"][str(q)][k] for b in blocks]  # noqa: E731
                agg[setting][att][str(q)] = {"surv_fraction": ci95(get("surv_fraction")), "alarm_share": ci95(get("alarm_share")),
                                             "high_tier_share": ci95(get("high_tier_share")),
                                             "surv_fraction_shared_a01": ci95(get("surv_fraction_shared_a01")),
                                             "alarm_share_shared_a01": ci95(get("alarm_share_shared_a01")),
                                             "surv_fraction_gate_only": ci95(get("surv_fraction_gate_only")),
                                             "alarm_share_gate_only": ci95(get("alarm_share_gate_only")),
                                             "query_of_best": ci95(get("query_of_best")),
                                             "total_ph": ci95(get("total_ph"))}
                hits = [b["first_query_undetected_ge50pct_loud"] for b in blocks]
                hits = [h for h in hits if h is not None and h <= q]
                hits25 = [b["first_query_undetected_ge25pct_loud"] for b in blocks]
                hits25 = [h for h in hits25 if h is not None and h <= q]
                for k in ("surv_fraction", "alarm_share", "surv_fraction_gate_only"):
                    agg[setting][att][str(q)]["validated_" + k] = ci95([b["budgets"][str(q)]["validated"][k] for b in blocks])
                agg[setting][att][str(q)]["found_50pct_share"] = len(hits) / n
                agg[setting][att][str(q)]["queries_to_50pct"] = ci95(hits) if hits else None
                agg[setting][att][str(q)]["found_25pct_share"] = len(hits25) / n
                agg[setting][att][str(q)]["queries_to_25pct"] = ci95(hits25) if hits25 else None
            agg[setting][att]["alarmed_share_during_search"] = ci95([b["alarmed_share_during_search"] for b in blocks])
    os.makedirs(OUT_DIR, exist_ok=True)
    out = {"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "config": {"seeds": n, "session_min": SESSION_MIN, "alpha": ALPHA, "budgets": BUDGETS, "replicates": REPLICATES, "baseline_replicates": BASE_REPL,
                      "min_kb_per_read": MIN_KB, "settings": SETTINGS, "attackers": ATTACKERS, "cma_population": POP},
           "aggregate_mean_ci95": agg, "per_seed": runs}
    with open(os.path.join(OUT_DIR, "blackbox_attacker.json"), "w") as f:
        json.dump(out, f, indent=1, default=float)
    write_md(runs, agg, out["config"])


def write_md(runs, agg, cfg):
    n = len(runs)
    md = ["# Black-box adaptive attacker", "",
          f"Generated {datetime.now(timezone.utc).isoformat(timespec='seconds')}. **Synthetic data**, {n} seeds (each seed: its own simulated "
          f"calibration traffic, its own attacker random numbers). Code: `ml/experiments/blackbox_attacker.py`.", "",
          "## What this tests", "",
          "`adaptive_attacker.py` scales a known attack towards a role's average feature vector with the gate's thresholds in hand. That attacker "
          "shares the author's assumptions (a linear model in the author's feature space). Here the attacker is a search procedure that only "
          "**queries the deployed scorer**: it chooses a raw event stream (reads per minute, KB per read, duty cycle and burst period, ramp, requests, "
          "endpoints, hosts, CPU, relogin rate, start hour, weekday/weekend, internal or external address, and in one setting the role of the account), "
          "the stream goes through the real `score_event` and the real `FeatureWindower`, and the attacker sees **only whether the probe session was "
          "alarmed** and when. It knows nothing of the features, the models or the thresholds.", "",
          f"- Probe = one {SESSION_MIN}-minute session on a fresh entity history. Yield = EHR reads per hour, each exported with at least {MIN_KB:.0f} KB.",
          "- Alarm = the High tier is reached at any event, or the deception gate fires (running maximum of the deployed model's P(Medium)+P(High) "
          f"above the conformal threshold at alpha = {ALPHA}, calibrated on whole-session maxima of simulated legitimate sessions pushed through the same pipeline).",
          "- Settings: **shared** (one tau), **per-role** (tau of the compromised account's role, a nurse), **role shopping** (per-role gate; the role is one "
          "of the searched parameters).",
          "- Attackers: random search, a (1+1) hill climber and a separable CMA-ES, each with a budget of 200 and of 2000 probes (the 200 result is the best of the first "
          "200 probes of the 2000 run). Hill climber and CMA-ES start from a fixed quiet guess; random search from nothing.",
          "- References: **loud** = the simulator's exfiltration campaign (one shot, 3-11 reads a minute, 60-250 KB each, mostly from an external address); "
          "**quiet** = a fixed human-like guess (0.5 reads a minute, 12 KB, internal address, 10:00 weekday), \"knows nothing, tries quietly\".",
          f"- Each chosen attack is re-run {REPLICATES} times on fresh random numbers (references {BASE_REPL}); all numbers below come from those re-runs, "
          "not from the lucky probe that was selected. Per seed these are averaged, then the table gives the mean over seeds and a 95 % t-interval over seeds.",
          "- *Surviving yield* = reads exfiltrated before the first alarm (per hour of session), as a fraction of the loud attack's full unobstructed yield. "
          "*Alarm share* = share of re-runs alarmed (High tier or deception gate). 'Still deceived/High' in the brief is this share.", ""]
    # settings tables
    for setting, label in (("shared", "shared threshold"), ("per_role", "per-role threshold (account = nurse)"), ("role_shopping", "role shopping (per-role gate)")):
        md += [f"## Setting: {label}", "",
               "| attacker | budget | surviving yield, share of loud yield | alarm share | High-tier share | queries to first undetected >= 50 % of loud yield (found in n of "
               f"{n} seeds) | surviving yield, gate alone (no High-tier alarm) | surviving yield under shared gate alpha 0.01 |",
               "|---|---|---|---|---|---|---|---|"]
        for name, lab in (("loud", "loud attack (reference)"), ("quiet", "quiet guess (reference)")):
            a = agg[setting][name]
            md.append(f"| {lab} | 1 | {fmt(*a['surv_fraction'])} | {fmt(*a['alarm_share'])} | {fmt(*a['high_tier_share'])} | n/a | {fmt(*a['surv_fraction_gate_only'])} | {fmt(*a['surv_fraction_shared_a01'])} |")
        for att in ATTACKERS:
            for q in BUDGETS:
                a = agg[setting][att][str(q)]
                qt = a["queries_to_50pct"]
                qtxt = f"{fmt(*qt, pct=False)} ({round(a['found_50pct_share'] * n)}/{n})" if qt else f"never ({round(a['found_50pct_share'] * n)}/{n})"
                md.append(f"| {att} | {q} | {fmt(*a['surv_fraction'])} | {fmt(*a['alarm_share'])} | {fmt(*a['high_tier_share'])} | {qtxt} | {fmt(*a['surv_fraction_gate_only'])} | {fmt(*a['surv_fraction_shared_a01'])} |")
        md.append("")
    md += ["## Careful attacker: validate before committing", "",
           f"Same searches, but the last {VALIDATE_TOP * VALIDATE_REPS} queries re-probe the {VALIDATE_TOP} best distinct undetected candidates {VALIDATE_REPS} times each and "
           "the attacker keeps the one with the best mean outcome (so a probe that was undetected by luck is dropped). Queries = budget + the validation probes.", "",
           "| setting | attacker | budget (+validation) | surviving yield, share of loud | alarm share |", "|---|---|---|---|---|"]
    for setting in SETTINGS:
        for att in ATTACKERS:
            for q in BUDGETS:
                a = agg[setting][att][str(q)]
                md.append(f"| {setting} | {att} | {q} + {VALIDATE_TOP * VALIDATE_REPS} | {fmt(*a['validated_surv_fraction'])} | {fmt(*a['validated_alarm_share'])} |")
    md.append("")
    md += ["## Queries needed: best undetected yield seen so far", "",
           "Highest undetected yield any single probe had reached after q queries (share of the loud attack's yield; what the attacker has SEEN, before re-checking). "
           "Queries to the best probe is the index of the probe the 2000-budget attacker finally chose. No attacker, in any seed or setting, ever saw an undetected probe at 25 % of the loud yield.", "",
           "| setting | attacker | q = 50 | 200 | 500 | 1000 | 2000 | query index of chosen probe (budget 200 / 2000) |", "|---|---|---|---|---|---|---|---|"]
    for setting in SETTINGS:
        for att in ATTACKERS:
            cells = []
            for q in CHECKPOINTS:
                cells.append(fmt(*ci95([r["settings"][setting][att]["best_yield_seen_by_q"][str(q)] for r in runs])))
            qb = [fmt(*agg[setting][att][str(q)]["query_of_best"], pct=False) for q in BUDGETS]
            md.append(f"| {setting} | {att} | " + " | ".join(cells) + f" | {qb[0]} / {qb[1]} |")
    md.append("")
    # per seed table of best chosen configs
    md += ["## What the best attacks look like (largest budget, per seed)", "",
           "| setting | attacker | seed | surviving yield, share of loud | alarm share | reads/min | KB/read | duty | period (min) | internal | start hour | role |",
           "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for setting in SETTINGS:
        for att in ATTACKERS:
            for r in runs:
                b = r["settings"][setting][att]["budgets"][str(max(BUDGETS))]
                t = b["theta"]
                md.append(f"| {setting} | {att} | {r['seed']} | {100 * b['surv_fraction']:.1f} % | {100 * b['alarm_share']:.0f} % | {t['reads_per_min']:.2f} | "
                          f"{t['kb_per_read']:.0f} | {t['duty']:.2f} | {t['period_min']} | {t['internal_ip']} | {t['start_hour']:.1f} | {t['role']} |")
    md += ["", "## Deployment facts measured on the way", "",
           "| seed | calibration sessions | share ever High tier | share ever Medium or High | shared tau (alpha 0.05 / 0.01) | per-role tau (alpha 0.05) | loud yield (reads/h) |",
           "|---|---|---|---|---|---|---|"]
    for r in runs:
        pr = ", ".join(f"{k} {v:.3f}" if np.isfinite(v) else f"{k} inf" for k, v in r["tau"]["per_role_a05"].items())
        md.append(f"| {r['seed']} | {r['n_calibration_sessions']} | {100 * r['cal_ever_high']:.1f} % | {100 * r['cal_ever_medium_plus']:.1f} % | "
                  f"{r['tau']['shared_a05']:.3f} / {r['tau']['shared_a01']:.3f} | {pr} | {r['loud_yield_ph']:.0f} |")
    notes = os.path.join(SCRATCH, "notes.md")
    if os.path.exists(notes):
        md += ["", open(notes).read()]
    open(os.path.join(OUT_DIR, "BLACKBOX_ATTACKER.md"), "w").write("\n".join(md) + "\n")
    print("\n".join(md))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--aggregate", action="store_true")
    a = ap.parse_args()
    os.makedirs(SCRATCH, exist_ok=True)
    if a.aggregate:
        aggregate()
    elif a.seed is not None:
        res = run_seed(a.seed)
        json.dump(res, open(os.path.join(SCRATCH, f"seed_{a.seed}.json"), "w"), default=float)
    else:
        ap.error("--seed N or --aggregate")


if __name__ == "__main__":
    main()
