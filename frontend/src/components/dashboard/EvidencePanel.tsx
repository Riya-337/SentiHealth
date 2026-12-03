import { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { BookOpen, FlaskConical, X } from "lucide-react";
import { apiJson, isDemoMode } from "@/lib/api";

// Shape of GET /api/evidence/summary (api/routes_evidence.py). Everything comes from files on the server.
interface Tier {
  tier: string;
  meaning: string;
  action: string;
}
interface OpenemrVersion {
  id: number;
  label: string;
  file: string;
  staff_flagged_pct: number;
  staff_high_pct: number;
  attacks_medium_plus: number;
  attacks_high: number;
  note: string;
}
interface Study {
  id: string;
  title: string;
  file: string;
  headline: string;
}
interface Summary {
  tiers: Tier[];
  supervised_model: string | null;
  sustained_flags: { window_min: number; medium_flags: number; high_flags: number; threshold: string } | null;
  range_guard: { factor: number; limits: Record<string, number> } | null;
  gate: { alpha_noise: number; n_cal: number; sessions_needed: number; active: boolean; margin_note: string } | null;
  openemr: { versions: OpenemrVersion[]; caveat: string };
  studies: Study[];
  data_note: string;
}

const TIER_STYLE: Record<string, string> = {
  Low: "bg-emerald-500/10 text-emerald-600",
  Medium: "bg-amber-500/10 text-amber-600",
  High: "bg-red-500/10 text-red-600",
};

function ReportViewer({ name, onClose }: { name: string; onClose: () => void }) {
  const [text, setText] = useState<string | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    apiJson<{ text?: string; error?: string }>(`/api/evidence/report/${name}`).then((r) => {
      if (r.ok && typeof r.data.text === "string") setText(r.data.text);
      else setError(r.data.error ?? `HTTP ${r.status}`);
    });
  }, [name]);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  // Rendered into document.body: inside the panel's animated section a `fixed` box is positioned against that
  // section and stacks under its siblings, so the report text mixed with the page behind it.
  return createPortal(
    <div
      role="dialog"
      aria-label={`Report ${name}`}
      aria-modal="true"
      className="fixed inset-0 z-[1000] flex items-center justify-center bg-black/50 p-4"
      onClick={onClose}
    >
      <div
        className="flex max-h-[85vh] w-full max-w-4xl flex-col rounded-xl border border-border bg-background p-5 text-foreground shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="mb-3 flex items-center justify-between gap-3">
          <h3 className="font-mono-sec text-sm font-semibold">evaluation/{name}</h3>
          <button
            onClick={onClose}
            aria-label="Close report"
            className="rounded-md p-1 text-muted-foreground hover:bg-muted"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <pre className="overflow-auto whitespace-pre-wrap break-words rounded-md bg-muted/40 p-3 text-[12px] leading-relaxed text-foreground">
          {error ? error : (text ?? "Loading…")}
        </pre>
      </div>
    </div>,
    document.body,
  );
}

/** What the tiers do, how alarms are decided, whether the deception gate is on, and what was measured. */
export function EvidencePanel() {
  const [s, setS] = useState<Summary | null>(null);
  const [error, setError] = useState("");
  const [open, setOpen] = useState<string | null>(null);

  useEffect(() => {
    if (isDemoMode()) {
      setError("Sign in to see the model evidence (not part of demo mode).");
      return;
    }
    apiJson<Summary & { error?: string }>("/api/evidence/summary").then((r) => {
      if (r.ok && Array.isArray(r.data.tiers)) setS(r.data);
      else setError(r.data.error ?? "Could not load the evidence summary.");
    });
  }, []);

  return (
    <section className="card-soft fade-in-up p-6" data-testid="evidence-panel">
      <h2 className="mb-1 flex items-center gap-2 text-[11px] font-semibold uppercase tracking-[0.12em] text-muted-foreground">
        <FlaskConical className="h-4 w-4" /> Model &amp; evidence
      </h2>
      {error && <p className="py-6 text-center text-sm text-muted-foreground">{error}</p>}
      {!s && !error && <p className="py-6 text-center text-sm text-muted-foreground">Loading…</p>}
      {s && (
        <div className="space-y-6">
          <p className="text-xs text-muted-foreground">
            {s.data_note} Deployed supervised model:{" "}
            <span className="font-mono-sec text-foreground">{s.supervised_model ?? "unknown"}</span>.
          </p>

          {/* tiers */}
          <div>
            <h3 className="mb-2 text-xs font-semibold text-muted-foreground">What each tier does</h3>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              {s.tiers.map((t) => (
                <div key={t.tier} className="rounded-lg border border-border p-3 text-[12.5px]">
                  <span className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${TIER_STYLE[t.tier] ?? ""}`}>
                    {t.tier}
                  </span>
                  <div className="mt-2 text-muted-foreground">{t.meaning}</div>
                  <div className="mt-1 font-medium">{t.action}</div>
                </div>
              ))}
            </div>
          </div>

          {/* how alarms are decided */}
          <div className="grid grid-cols-1 gap-4 text-[12.5px] md:grid-cols-2">
            <div className="rounded-lg border border-border p-3">
              <div className="font-semibold">Sustained anomaly flags</div>
              {s.sustained_flags ? (
                <p className="mt-1 text-muted-foreground">
                  One stray Isolation-Forest flag is noise. <strong className="text-foreground">Medium</strong> needs{" "}
                  {s.sustained_flags.medium_flags} flags from the same user and address within{" "}
                  {s.sustained_flags.window_min} minutes; <strong className="text-foreground">High</strong> needs{" "}
                  {s.sustained_flags.high_flags} flags plus support from the supervised model or a rule. In simulation this
                  cut false Medium alerts from 44 % to about 23 % of legitimate sessions.
                </p>
              ) : (
                <p className="mt-1 text-muted-foreground">Not configured: a single flag raises Medium.</p>
              )}
            </div>
            <div className="rounded-lg border border-border p-3">
              <div className="font-semibold">Range guard</div>
              {s.range_guard ? (
                <p className="mt-1 text-muted-foreground">
                  Activity more than {s.range_guard.factor}× the highest normal level seen in training goes straight to
                  High (tree models cannot extrapolate): e.g. more than{" "}
                  {Math.round(s.range_guard.factor * (s.range_guard.limits.f5_ehr_reads ?? 0))} chart reads in 5 minutes.
                </p>
              ) : (
                <p className="mt-1 text-muted-foreground">Not configured.</p>
              )}
            </div>
          </div>

          {/* gate calibration */}
          <div className="rounded-lg border border-border p-3 text-[12.5px]" data-testid="gate-progress">
            <div className="font-semibold">Deception gate calibration</div>
            {s.gate ? (
              <>
                <div className="mt-1 text-muted-foreground">
                  {s.gate.active
                    ? "Active: decoy data can be served, bounded per role."
                    : "Off (fail-safe): no decoy data is served to anyone yet."}{" "}
                  {s.gate.n_cal} of about {s.gate.sessions_needed} legitimate sessions needed for α ={" "}
                  {(100 * s.gate.alpha_noise).toFixed(0)} %. {s.gate.margin_note}
                </div>
                <div
                  className="mt-2 h-2 overflow-hidden rounded-full bg-muted"
                  role="progressbar"
                  aria-valuenow={Math.min(s.gate.n_cal, s.gate.sessions_needed)}
                  aria-valuemin={0}
                  aria-valuemax={s.gate.sessions_needed}
                >
                  <div
                    className="h-full bg-brand"
                    style={{ width: `${Math.min(100, (100 * s.gate.n_cal) / Math.max(1, s.gate.sessions_needed))}%` }}
                  />
                </div>
              </>
            ) : (
              <div className="mt-1 text-muted-foreground">
                Not calibrated: run scripts/calibrate_deception.py once enough legitimate traffic has been logged.
              </div>
            )}
          </div>

          {/* OpenEMR versions */}
          <div>
            <h3 className="mb-1 text-xs font-semibold text-muted-foreground">
              OpenEMR, the same recorded traffic scored five times
            </h3>
            <p className="mb-2 text-xs text-muted-foreground">{s.openemr.caveat}</p>
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-border text-left text-[11px] uppercase tracking-wider text-muted-foreground">
                    <th className="py-2 pr-4 font-medium">Version</th>
                    <th className="py-2 pr-4 font-medium">Staff events flagged</th>
                    <th className="py-2 pr-4 font-medium">Attacks Medium+</th>
                    <th className="py-2 pr-4 font-medium">Attacks High</th>
                    <th className="py-2 pr-4 font-medium" />
                  </tr>
                </thead>
                <tbody>
                  {s.openemr.versions.map((v) => (
                    <tr key={v.id} className="border-b border-border/60 align-top last:border-0">
                      <td className="py-2 pr-4">
                        <div className="font-medium">
                          {v.id}. {v.label}
                        </div>
                        <div className="text-xs text-muted-foreground">{v.note}</div>
                      </td>
                      <td className="py-2 pr-4 font-mono-sec">
                        {v.staff_flagged_pct.toFixed(0)} %
                        <div className="text-xs text-muted-foreground">High {v.staff_high_pct.toFixed(1)} %</div>
                      </td>
                      <td className="py-2 pr-4 font-mono-sec">{v.attacks_medium_plus} / 10</td>
                      <td className="py-2 pr-4 font-mono-sec">{v.attacks_high} / 10</td>
                      <td className="py-2 pr-4">
                        <button
                          onClick={() => setOpen(v.file)}
                          className="text-xs text-brand underline"
                          aria-label={`Read ${v.file}`}
                        >
                          Read
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* studies */}
          <div>
            <h3 className="mb-2 text-xs font-semibold text-muted-foreground">Studies and reports</h3>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              {s.studies.map((st) => (
                <div key={st.id} className="flex flex-col justify-between rounded-lg border border-border p-3 text-[12.5px]">
                  <div>
                    <div className="font-semibold">{st.title}</div>
                    <p className="mt-1 text-muted-foreground">{st.headline}</p>
                  </div>
                  <button
                    onClick={() => setOpen(st.file)}
                    className="mt-2 flex items-center gap-1 self-start text-xs text-brand underline"
                  >
                    <BookOpen className="h-3 w-3" /> Read report
                  </button>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
      {open && <ReportViewer name={open} onClose={() => setOpen(null)} />}
    </section>
  );
}
