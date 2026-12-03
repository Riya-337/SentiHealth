import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const apiJson = vi.fn();
vi.mock("@/lib/api", () => ({ apiJson: (...a: unknown[]) => apiJson(...a), isDemoMode: () => false }));
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() } }));

import { DeceptionSafetyCard, GuidedDemo } from "./DemoPanel";

const ok = (data: unknown) => Promise.resolve({ ok: true, status: 200, data });
const idle = { demo: { running: false, current: null, done: [], failed: [], order: ["brute_force", "port_scan", "ddos", "exfiltration"], finished_at: null }, running: [] };

beforeEach(() => apiJson.mockReset());

describe("GuidedDemo", () => {
  it("lists the four attacks in order and starts the demo with one click", async () => {
    apiJson.mockImplementation((path: unknown) => (String(path).endsWith("/status") ? ok(idle) : ok({ success: true })));
    render(<GuidedDemo />);
    const steps = await screen.findAllByText(/^\d\. /);
    expect(steps.map((s) => s.textContent?.replace(/\s*[·✓✗…]$/, ""))).toEqual(["1. brute force", "2. port scan", "3. ddos", "4. exfiltration"]);

    await userEvent.click(screen.getByRole("button", { name: /run full demo/i }));
    expect(apiJson).toHaveBeenCalledWith("/api/admin/simulate/demo", {});
  });

  it("shows progress while it runs and disables the button", async () => {
    apiJson.mockResolvedValue(
      await ok({ demo: { ...idle.demo, running: true, current: "port_scan", done: ["brute_force"] }, running: ["port_scan"] }),
    );
    render(<GuidedDemo />);
    const button = await screen.findByRole("button", { name: /demo running/i });
    expect(button).toBeDisabled();
    expect(screen.getByText(/1\. brute force ✓/)).toBeInTheDocument();
    expect(screen.getByText(/2\. port scan …/)).toBeInTheDocument();
    expect(screen.getByText(/3\. ddos ·/)).toBeInTheDocument();
  });

  it("reports what finished and what failed", async () => {
    apiJson.mockResolvedValue(
      await ok({ demo: { ...idle.demo, done: ["brute_force", "ddos"], failed: ["port_scan"], finished_at: "2026-12-02T11:50:00+00:00" }, running: [] }),
    );
    render(<GuidedDemo />);
    expect(await screen.findByText(/2 of 4 completed, failed: port scan/)).toBeInTheDocument();
  });
});

const safety = (over: object = {}) => ({
  deception_enabled: true,
  gate: { alpha_noise: 0.01, alpha_full: 0.002, n_cal: 5000, roles: 12, active: true, sessions_needed: 99 },
  fail_safe: false,
  never_deceived: { safe_vlans: ["clinical"], allowlisted: 2 },
  live: { flagged: 10, none: 8, noise_only: 1, full: 1 },
  benchmark: { detector: "xgb", alpha: 0.01, legit_deceived: 0.0101, roles_above_alpha: [0, 145], per_role_worst_role: 0.0668, shared_worst_role: 0.0848 },
  ...over,
});

describe("DeceptionSafetyCard", () => {
  it("states the alpha bound, the exemptions, the live counts and the benchmark", async () => {
    apiJson.mockResolvedValue(await ok(safety()));
    render(<DeceptionSafetyCard />);
    expect(await screen.findByText("≤ 1.0 %")).toBeInTheDocument();
    expect(screen.getByText(/5,000 legitimate sessions across 12 roles/)).toBeInTheDocument();
    expect(screen.getByText(/2 allow-listed clinician account/)).toBeInTheDocument();
    expect(screen.getByText(/10 flagged session\(s\)/)).toBeInTheDocument();
    expect(screen.getByText(/1\.01 % of legitimate sessions deceived at α = 1 %/)).toBeInTheDocument();
    expect(screen.getByText(/Roles above α:\s*0 of 145/)).toBeInTheDocument();
  });

  it("does not claim a bound while the gate is too small to deceive anyone", async () => {
    apiJson.mockResolvedValue(await ok(safety({ gate: { alpha_noise: 0.01, alpha_full: 0.002, n_cal: 34, roles: 1, active: false, sessions_needed: 99 }, fail_safe: true })));
    render(<DeceptionSafetyCard />);
    expect(await screen.findByText("Deception off (fail-safe)")).toBeInTheDocument();
    expect(screen.queryByText("≤ 1.0 %")).toBeNull();
    expect(screen.getByText(/Only 34 legitimate sessions so far; about 99 are needed/)).toBeInTheDocument();
  });

  it("says so when no gate has been calibrated or no benchmark exists", async () => {
    apiJson.mockResolvedValue(await ok(safety({ gate: null, fail_safe: true, benchmark: null })));
    render(<DeceptionSafetyCard />);
    expect(await screen.findByText("Gate not calibrated")).toBeInTheDocument();
    expect(screen.getByText(/Benchmark results not generated/)).toBeInTheDocument();
    await waitFor(() => expect(apiJson).toHaveBeenCalledWith("/api/deception/safety"));
  });
});
