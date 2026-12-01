import { useEffect, useState } from "react";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  ResponsiveContainer,
  ReferenceLine,
  Legend,
  Tooltip,
} from "recharts";
import { apiFetch, authToken, isDemoMode } from "@/lib/api";

// Shape of GET /api/research (api/dashboard.py: _research_summary).
type Rule = {
  legit_deceived: number;
  worst_role: number;
  roles_above_alpha: [number, number] | null;
  malicious_deceived: number;
};
type Detector = {
  session_roc_auc: number;
  session_pr_auc: number;
  rows: { alpha: number; per_role: Rule; shared: Rule }[];
  roles_at_0_01: { role: string; per_role: number; shared: number }[];
};
type Research = {
  info: {
    events: number;
    users: number;
    sessions: number;
    malicious_sessions: number;
    groups: number;
  };
  seeds: number;
  detectors: Record<string, Detector>;
};

const LABEL: Record<string, string> = { xgb: "XGBoost", iforest: "Isolation Forest" };
const pct = (x: number) => `${(100 * x).toFixed(2)} %`;
const above = (r: Rule) =>
  r.roles_above_alpha ? `${r.roles_above_alpha[0]} / ${r.roles_above_alpha[1]}` : "n/a";

export function ResearchPanel() {
  const [data, setData] = useState<Research | null>(null);
  const [error, setError] = useState("");
  const [det, setDet] = useState("xgb");

  useEffect(() => {
    if (isDemoMode())
      return setError("Sign in to see the research results (not part of demo mode).");
    apiFetch("/api/research", { headers: { Authorization: `Bearer ${authToken()}` } })
      .then(async (r) =>
        r.ok
          ? setData(await r.json())
          : setError((await r.json().catch(() => ({}))).error ?? `HTTP ${r.status}`),
      )
      .catch(() => setError("Backend unreachable."));
  }, []);

  const d = data?.detectors[det];
  // The roles where a shared threshold is worst: the per-role gate's effect is clearest there.
  const roles = d ? [...d.roles_at_0_01].sort((a, b) => b.shared - a.shared).slice(0, 12) : [];

  return (
    <section className="card-soft fade-in-up p-6">
      <div className="mb-1 flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-[11px] font-semibold uppercase tracking-[0.12em] text-muted-foreground">
          Research: safety-bounded deception (CERT r4.2, time-ordered)
        </h2>
        {data && (
          <div
            className="flex gap-1 rounded-lg border border-border p-1 text-xs"
            role="tablist"
            aria-label="Detector"
          >
            {Object.keys(data.detectors).map((k) => (
              <button
                key={k}
                role="tab"
                aria-selected={det === k}
                onClick={() => setDet(k)}
                className={`rounded-md px-3 py-1 ${det === k ? "bg-brand-soft font-semibold text-brand" : "text-muted-foreground"}`}
              >
                {LABEL[k] ?? k}
              </button>
            ))}
          </div>
        )}
      </div>
      {error && <p className="py-6 text-center text-sm text-muted-foreground">{error}</p>}
      {!data && !error && (
        <p className="py-6 text-center text-sm text-muted-foreground">Loading…</p>
      )}
      {data && d && (
        <>
          <p className="mb-4 text-xs text-muted-foreground">
            Bound per staff role: P(legitimate session ever deceived) ≤ α.{" "}
            {data.info.events.toLocaleString()} events, {data.info.users.toLocaleString()} users,{" "}
            {data.info.sessions.toLocaleString()} sessions (
            {data.info.malicious_sessions.toLocaleString()} malicious), {data.info.groups} roles,
            mean of {data.seeds} seeds. Session ROC-AUC {d.session_roc_auc.toFixed(3)}, PR-AUC{" "}
            {d.session_pr_auc.toFixed(3)}. "Roles above α" counts role-seeds significantly above α
            with users as clusters (roles of 5+ users).
          </p>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left text-[11px] uppercase tracking-wider text-muted-foreground">
                  <th className="py-2 pr-4 font-medium normal-case">α</th>
                  <th className="py-2 pr-4 font-medium">Legit deceived</th>
                  <th className="py-2 pr-4 font-medium">Worst role</th>
                  <th className="py-2 pr-4 font-medium normal-case">Roles above α</th>
                  <th className="py-2 pr-4 font-medium">Shared threshold: worst role</th>
                  <th className="py-2 pr-4 font-medium normal-case">Shared: roles above α</th>
                  <th className="py-2 pr-4 font-medium">Malicious sessions deceived</th>
                </tr>
              </thead>
              <tbody>
                {d.rows.map((r) => (
                  <tr
                    key={r.alpha}
                    className={`border-b border-border/60 last:border-0 ${r.alpha === 0.01 ? "font-semibold" : ""}`}
                  >
                    <td className="py-2 pr-4 font-mono-sec">{r.alpha}</td>
                    <td className="py-2 pr-4 font-mono-sec">{pct(r.per_role.legit_deceived)}</td>
                    <td className="py-2 pr-4 font-mono-sec">{pct(r.per_role.worst_role)}</td>
                    <td className="py-2 pr-4 font-mono-sec">{above(r.per_role)}</td>
                    <td className="py-2 pr-4 font-mono-sec">{pct(r.shared.worst_role)}</td>
                    <td className="py-2 pr-4 font-mono-sec">{above(r.shared)}</td>
                    <td className="py-2 pr-4 font-mono-sec">
                      {pct(r.per_role.malicious_deceived)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <h3 className="mb-2 mt-6 text-xs font-semibold text-muted-foreground">
            Legitimate sessions deceived per role at α = 1 % (12 roles where a shared threshold is
            worst)
          </h3>
          <div
            className="h-[360px] w-full"
            role="img"
            aria-label="Per-role deception rate, per-role gate versus shared threshold"
          >
            <ResponsiveContainer>
              <BarChart
                data={roles}
                layout="vertical"
                margin={{ top: 4, right: 24, left: 8, bottom: 4 }}
              >
                <XAxis
                  type="number"
                  tickFormatter={(v: number) => `${(100 * v).toFixed(0)} %`}
                  tick={{ fontSize: 10, fill: "var(--muted-foreground)" }}
                  stroke="var(--border)"
                />
                <YAxis
                  type="category"
                  dataKey="role"
                  width={170}
                  tick={{ fontSize: 10, fill: "var(--muted-foreground)" }}
                  stroke="var(--border)"
                />
                <Tooltip formatter={(v: number) => pct(v)} />
                <Legend wrapperStyle={{ fontSize: 11 }} />
                <ReferenceLine
                  x={0.01}
                  stroke="var(--destructive)"
                  strokeDasharray="4 3"
                  label={{ value: "α", fill: "var(--destructive)", fontSize: 11, position: "top" }}
                />
                <Bar
                  dataKey="shared"
                  name="Shared threshold"
                  fill="oklch(0.75 0.12 60)"
                  radius={[0, 4, 4, 0]}
                />
                <Bar
                  dataKey="per_role"
                  name="Per-role gate"
                  fill="oklch(0.55 0.2 255)"
                  radius={[0, 4, 4, 0]}
                />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </>
      )}
    </section>
  );
}
