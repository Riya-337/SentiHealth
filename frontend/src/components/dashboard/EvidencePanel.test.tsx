import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const apiJson = vi.fn();
let demo = false;
vi.mock("@/lib/api", () => ({ apiJson: (...a: unknown[]) => apiJson(...a), isDemoMode: () => demo }));

import { EvidencePanel } from "./EvidencePanel";

const ok = (data: unknown) => Promise.resolve({ ok: true, status: 200, data });
const summary = (over: object = {}) => ({
  tiers: [
    { tier: "Low", meaning: "Normal for this user and address.", action: "Log only." },
    { tier: "Medium", meaning: "Unusual, or a rule fired.", action: "Restrict and alert an analyst." },
    { tier: "High", meaning: "Attack.", action: "Throttle and wait for a human." },
  ],
  supervised_model: "rf_calibrated",
  sustained_flags: { window_min: 15, medium_flags: 3, high_flags: 5, threshold: "fpr_0p5pct" },
  range_guard: { factor: 3, limits: { f5_ehr_reads: 10 } },
  gate: { alpha_noise: 0.01, n_cal: 34, sessions_needed: 99, active: false, margin_note: "The default 0.7 margin raises the need to about 142 sessions." },
  openemr: {
    caveat: "One recorded run. Not hospital data.",
    versions: [
      { id: 1, label: "Original models", file: "OPENEMR_before_retrain.md", staff_flagged_pct: 100, staff_high_pct: 1.2, attacks_medium_plus: 10, attacks_high: 10, note: "Flagged every staff event." },
      { id: 5, label: "Plus sustained flags (current)", file: "OPENEMR.md", staff_flagged_pct: 0, staff_high_pct: 0, attacks_medium_plus: 10, attacks_high: 9, note: "Slow stolen login stays Medium." },
    ],
  },
  studies: [{ id: "baselines", title: "Baselines and ablations", file: "BASELINES.md", headline: "XGBoost ties the unsupervised detectors on AUROC." }],
  data_note: "All studies use simulated data unless a report says otherwise.",
  ...over,
});

beforeEach(() => {
  apiJson.mockReset();
  demo = false;
});

describe("EvidencePanel", () => {
  it("explains the three tiers and the deployed model", async () => {
    apiJson.mockResolvedValue(await ok(summary()));
    render(<EvidencePanel />);
    expect(await screen.findByText("Restrict and alert an analyst.")).toBeInTheDocument();
    expect(screen.getByText("Throttle and wait for a human.")).toBeInTheDocument();
    expect(screen.getByText("rf_calibrated")).toBeInTheDocument();
    expect(screen.getByText(/All studies use simulated data/)).toBeInTheDocument();
  });

  it("states the sustained-flag rule and the range guard with the numbers in force", async () => {
    apiJson.mockResolvedValue(await ok(summary()));
    render(<EvidencePanel />);
    const rule = await screen.findByText((_, el) => el?.tagName === "P" && /Medium\s+needs 3 flags from the same user and address within\s+15 minutes/.test(el.textContent ?? ""));
    expect(rule.textContent).toMatch(/High\s+needs\s+5 flags plus support/);
    expect(screen.getByText(/more than 30 chart reads in 5 minutes/)).toBeInTheDocument();
  });

  it("shows the gate as off with its calibration progress", async () => {
    apiJson.mockResolvedValue(await ok(summary()));
    render(<EvidencePanel />);
    const box = await screen.findByTestId("gate-progress");
    expect(within(box).getByText(/Off \(fail-safe\)/)).toBeInTheDocument();
    expect(within(box).getByText(/34 of about 99 legitimate sessions/)).toBeInTheDocument();
    expect(within(box).getByRole("progressbar")).toHaveAttribute("aria-valuenow", "34");
  });

  it("shows the gate as active when it is calibrated", async () => {
    apiJson.mockResolvedValue(await ok(summary({ gate: { alpha_noise: 0.01, n_cal: 500, sessions_needed: 99, active: true, margin_note: "" } })));
    render(<EvidencePanel />);
    expect(await screen.findByText(/Active: decoy data can be served/)).toBeInTheDocument();
    expect(screen.getByRole("progressbar")).toHaveAttribute("aria-valuenow", "99");   // capped at the need
  });

  it("says so when the gate was never calibrated", async () => {
    apiJson.mockResolvedValue(await ok(summary({ gate: null })));
    render(<EvidencePanel />);
    expect(await screen.findByText(/Not calibrated: run scripts\/calibrate_deception.py/)).toBeInTheDocument();
  });

  it("lists the OpenEMR versions with their numbers and the caveat", async () => {
    apiJson.mockResolvedValue(await ok(summary()));
    render(<EvidencePanel />);
    expect(await screen.findByText(/1\. Original models/)).toBeInTheDocument();
    expect(screen.getByText(/5\. Plus sustained flags \(current\)/)).toBeInTheDocument();
    expect(screen.getByText("9 / 10")).toBeInTheDocument();
    expect(screen.getByText("One recorded run. Not hospital data.")).toBeInTheDocument();
  });

  it("opens a report from the studies list and closes it", async () => {
    apiJson.mockImplementation((path: unknown) =>
      String(path).startsWith("/api/evidence/report/") ? ok({ name: "BASELINES.md", text: "# Baselines and ablations\nXGBoost vs the rest" }) : ok(summary()),
    );
    render(<EvidencePanel />);
    await userEvent.click(await screen.findByRole("button", { name: /read report/i }));
    const dialog = await screen.findByRole("dialog", { name: /BASELINES.md/ });
    await waitFor(() => expect(within(dialog).getByText(/XGBoost vs the rest/)).toBeInTheDocument());
    expect(apiJson).toHaveBeenCalledWith("/api/evidence/report/BASELINES.md");
    await userEvent.click(screen.getByRole("button", { name: /close report/i }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("renders the report outside the panel (document.body) and closes on Escape", async () => {
    apiJson.mockImplementation((path: unknown) =>
      String(path).startsWith("/api/evidence/report/") ? ok({ name: "BASELINES.md", text: "report text" }) : ok(summary()),
    );
    const { container } = render(<EvidencePanel />);
    await userEvent.click(await screen.findByRole("button", { name: /read report/i }));
    const dialog = await screen.findByRole("dialog");
    expect(container.contains(dialog)).toBe(false);          // portal: not inside the animated section
    await userEvent.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("shows the server's message when a report cannot be read", async () => {
    apiJson.mockImplementation((path: unknown) =>
      String(path).startsWith("/api/evidence/report/") ? Promise.resolve({ ok: false, status: 404, data: { error: "Report file not found on this installation." } }) : ok(summary()),
    );
    render(<EvidencePanel />);
    await userEvent.click(await screen.findByRole("button", { name: "Read OPENEMR.md" }));
    expect(await screen.findByText("Report file not found on this installation.")).toBeInTheDocument();
  });

  it("does not call the server in demo mode and says why", async () => {
    demo = true;
    render(<EvidencePanel />);
    expect(await screen.findByText(/not part of demo mode/)).toBeInTheDocument();
    expect(apiJson).not.toHaveBeenCalled();
  });

  it("shows an error instead of crashing when the summary fails", async () => {
    apiJson.mockResolvedValue({ ok: false, status: 500, data: {} });
    render(<EvidencePanel />);
    expect(await screen.findByText(/Could not load the evidence summary/)).toBeInTheDocument();
  });
});
