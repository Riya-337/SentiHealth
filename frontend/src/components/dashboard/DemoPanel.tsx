import { useCallback, useEffect, useState } from "react";
import { toast } from "sonner";
import { Play, ShieldCheck } from "lucide-react";
import { apiJson, isDemoMode } from "@/lib/api";

/* ---------------------------------------------------------------- guided demo: the four simulators in order */

interface DemoStatus {
  demo: { running: boolean; current: string | null; done: string[]; failed: string[]; order: string[]; finished_at: string | null };
  running: string[];
}

const label = (n: string) => n.replace("_", " ");

/** One button that runs brute force, port scan, DDoS and exfiltration one after the other, with live progress. */
export function GuidedDemo() {
  const [st, setSt] = useState<DemoStatus | null>(null);
  const [starting, setStarting] = useState(false);

  const load = useCallback(async () => {
    const r = await apiJson<DemoStatus>("/api/admin/simulate/status");
    if (r.ok) setSt(r.data);
  }, []);

  useEffect(() => {
    if (isDemoMode()) return;
    load();
  }, [load]);

  const busy = !!st && (st.demo.running || st.running.length > 0);
  useEffect(() => {
    if (!busy) return;
    const id = setInterval(load, 3000);
    return () => clearInterval(id);
  }, [busy, load]);

  const start = async () => {
    if (isDemoMode()) return toast.info("Demo mode: simulations are disabled.");
    setStarting(true);
    const r = await apiJson("/api/admin/simulate/demo", {});
    setStarting(false);
    if (!r.ok) return toast.error(r.data.message || "Could not start the demo.");
    toast.success("Guided demo started (about 5 minutes). Watch the triage queue on the Overview page.");
    load();
  };

  const order = st?.demo.order ?? ["brute_force", "port_scan", "ddos", "exfiltration"];
  const stateOf = (n: string) =>
    st?.demo.done.includes(n) ? "done" : st?.demo.failed.includes(n) ? "failed" : st?.demo.running && st.demo.current === n ? "running" : "waiting";
  const mark: Record<string, string> = { done: "✓", failed: "✗", running: "…", waiting: "·" };
  const tone: Record<string, string> = { done: "text-green-400", failed: "text-red-400", running: "text-amber-400", waiting: "text-muted-foreground" };

  return (
    <div className="mt-4 rounded-xl border border-border p-3" data-testid="guided-demo">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <div className="font-semibold">Guided demo</div>
          <div className="text-muted-foreground">Runs all four attacks in order (about 5 minutes) so you do not start each by hand.</div>
        </div>
        <button
          type="button"
          disabled={starting || busy}
          onClick={start}
          className="inline-flex items-center gap-1 rounded-lg bg-primary px-3 py-1.5 text-[12px] font-semibold text-primary-foreground disabled:opacity-50"
        >
          <Play className="h-3 w-3" /> {busy ? "Demo running…" : "Run full demo"}
        </button>
      </div>
      <ol className="mt-3 flex flex-wrap gap-x-5 gap-y-1 font-mono-sec text-[11.5px]">
        {order.map((n, i) => {
          const s = stateOf(n);
          return (
            <li key={n} className={tone[s]}>
              {i + 1}. {label(n)} {mark[s]}
            </li>
          );
        })}
      </ol>
      {st?.demo.finished_at && !busy && (
        <div className="mt-2 text-muted-foreground">
          Finished {st.demo.finished_at.slice(11, 19)} UTC: {st.demo.done.length} of {order.length} completed
          {st.demo.failed.length ? `, failed: ${st.demo.failed.map(label).join(", ")}` : ""}.
        </div>
      )}
    </div>
  );
}

/* ---------------------------------------------------------------- the headline claim, with the numbers behind it */

interface Safety {
  deception_enabled: boolean;
  gate: { alpha_noise: number; alpha_full: number; n_cal: number; roles: number; active: boolean; sessions_needed: number } | null;
  fail_safe: boolean;
  never_deceived: { safe_vlans: string[]; allowlisted: number };
  live: { flagged: number; none: number; noise_only: number; full: number };
  benchmark: { detector: string; alpha: number; legit_deceived: number; roles_above_alpha: [number, number] | null; per_role_worst_role: number; shared_worst_role: number } | null;
}

const pct = (x: number, d = 2) => `${(100 * x).toFixed(d)} %`;

/** How rarely a real clinician is shown fake data: the alpha bound, the exemptions, the live counts, the benchmark result. */
export function DeceptionSafetyCard() {
  const [s, setS] = useState<Safety | null>(null);
  useEffect(() => {
    if (isDemoMode()) return;
    const load = () =>
      apiJson<Safety>("/api/deception/safety").then((r) => {
        if (r.ok) setS(r.data);
      });
    load();
    const id = setInterval(load, 10000);
    return () => clearInterval(id);
  }, []);

  const deceived = s ? s.live.noise_only + s.live.full : 0;
  return (
    <section className="card-soft fade-in-up p-6" data-testid="deception-safety">
      <h2 className="mb-3 flex items-center gap-2 text-[11px] font-semibold uppercase tracking-[0.12em] text-muted-foreground">
        <ShieldCheck className="h-4 w-4" /> Deception safety
      </h2>
      {!s ? (
        <p className="text-sm text-muted-foreground">{isDemoMode() ? "Not available in demo mode." : "Loading…"}</p>
      ) : (
        <div className="grid grid-cols-1 gap-4 text-[12.5px] md:grid-cols-2 xl:grid-cols-4">
          <div>
            <div className="text-muted-foreground">Bound on a legitimate session being deceived</div>
            {s.gate?.active ? (
              <div className="mt-1 text-2xl font-semibold">≤ {pct(s.gate.alpha_noise, 1)}</div>
            ) : (
              <div className="mt-1 text-lg font-semibold text-amber-400">{s.gate ? "Deception off (fail-safe)" : "Gate not calibrated"}</div>
            )}
            <div className="text-muted-foreground">
              {s.gate?.active
                ? `per role, calibrated on ${s.gate.n_cal.toLocaleString()} legitimate sessions across ${s.gate.roles} roles; full decoys ≤ ${pct(s.gate.alpha_full, 1)}`
                : s.gate
                  ? `Only ${s.gate.n_cal} legitimate sessions so far; about ${s.gate.sessions_needed} are needed for α = ${pct(s.gate.alpha_noise, 0)}. Until then no decoy data is served to anyone.`
                  : "Fail-safe: no decoy data is served to anyone until scripts/calibrate_deception.py has been run."}
            </div>
          </div>
          <div>
            <div className="font-semibold">Never deceived</div>
            <div className="text-muted-foreground">
              Sessions on the {s.never_deceived.safe_vlans.join(", ")} network, and {s.never_deceived.allowlisted} allow-listed clinician account(s), unless the session contradicts itself.
            </div>
            <div className="mt-2 text-muted-foreground">Deception is {s.deception_enabled ? "enabled" : "switched off"} in the policy.</div>
          </div>
          <div>
            <div className="font-semibold">Live, since the log started</div>
            <div className="mt-1 text-muted-foreground">
              {s.live.flagged} flagged session(s): <span className="text-foreground">{deceived}</span> served deception (noise {s.live.noise_only}, decoys {s.live.full}), {s.live.none} not.
            </div>
          </div>
          <div>
            <div className="font-semibold">Measured on CERT r4.2</div>
            {s.benchmark ? (
              <div className="mt-1 text-muted-foreground">
                {pct(s.benchmark.legit_deceived)} of legitimate sessions deceived at α = {pct(s.benchmark.alpha, 0)} ({s.benchmark.detector}). Roles above α:{" "}
                {s.benchmark.roles_above_alpha ? `${s.benchmark.roles_above_alpha[0]} of ${s.benchmark.roles_above_alpha[1]}` : "n/a"}. Worst role {pct(s.benchmark.per_role_worst_role, 1)}, against {pct(s.benchmark.shared_worst_role, 1)} with one shared threshold.
              </div>
            ) : (
              <div className="mt-1 text-muted-foreground">Benchmark results not generated on this installation.</div>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
