import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const apiJson = vi.fn();
const apiFetch = vi.fn();
const demo = vi.fn(() => false);
vi.mock("@/lib/api", () => ({
  apiJson: (...a: unknown[]) => apiJson(...a),
  apiFetch: (...a: unknown[]) => apiFetch(...a),
  isDemoMode: () => demo(),
  ask: vi.fn(),
  askTotp: vi.fn(),
  authToken: () => "tok",
}));
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn(), info: vi.fn() }));
vi.mock("sonner", () => ({ toast }));

import { ApiHealth, MaskedIp, PrivacyToggle, TriagePanel, type Incident } from "./Triage";

const incident = (over: Partial<Incident> = {}): Incident => ({
  id: "i1",
  ip: "203.0.113.7",
  users: ["U0001"],
  start: "2026-12-02T10:00:00+00:00",
  end: "2026-12-02T10:05:00+00:00",
  n_events: 4,
  tiers: { Low: 0, Medium: 1, High: 3 },
  peak_tier: "High",
  peak_score: 0.9123,
  status: "pending",
  blocked: false,
  snoozed: null,
  label: null,
  reason: "Failed logins far above normal.",
  attack_types: ["brute_force"],
  shap_url: "",
  ...over,
});

/** Serve a list of incidents from /api/incidents; any other call succeeds. */
function serve(list: Incident[]) {
  apiJson.mockImplementation(async (path: string) =>
    String(path).startsWith("/api/incidents?") ? { ok: true, status: 200, data: { incidents: list } } : { ok: true, status: 200, data: {} },
  );
}

beforeEach(() => {
  apiJson.mockReset();
  apiFetch.mockReset();
  demo.mockReturnValue(false);
  Object.values(toast).forEach((t) => t.mockReset());
  localStorage.clear();
});

describe("TriagePanel", () => {
  it("shows an empty state when there are no incidents", async () => {
    serve([]);
    render(<TriagePanel isAdmin hideLow={false} />);
    expect(await screen.findByText("No incidents yet.")).toBeInTheDocument();
    expect(screen.getByText(/Triage queue · 0 incidents/)).toBeInTheDocument();
  });

  it("lists incidents with tier, status, score, sensor and the reason", async () => {
    serve([incident(), incident({ id: "i2", ip: "198.51.100.2", peak_tier: "Medium", peak_score: 0.5, status: "resolved", reason: "", attack_types: [] })]);
    localStorage.setItem("sentihealth.privacyMode", "0");
    render(<TriagePanel isAdmin hideLow={false} />);
    expect(await screen.findByText("203.0.113.7")).toBeInTheDocument();
    expect(screen.getByText(/Triage queue · 2 incidents/)).toBeInTheDocument();
    expect(screen.getByText("High")).toBeInTheDocument();
    expect(screen.getByText("Medium")).toBeInTheDocument();
    expect(screen.getByText(/peak 0\.912/)).toBeInTheDocument();
    expect(screen.getByText("sensor: brute_force")).toBeInTheDocument();
    expect(screen.getByText("Failed logins far above normal.")).toBeInTheDocument();
    expect(screen.getByText("No explanation.")).toBeInTheDocument();
    expect(screen.getByText("1 awaiting decision")).toBeInTheDocument();
  });

  it("pseudonymises addresses by default and does not show the real one", async () => {
    serve([incident()]);
    render(<TriagePanel isAdmin hideLow={false} />);
    expect(await screen.findByTitle(/Reveal \(recorded in the audit chain\)/)).toBeInTheDocument();
    expect(screen.queryByText("203.0.113.7")).toBeNull();
  });

  it("hides resolved Low incidents when asked, but keeps pending ones", async () => {
    serve([
      incident({ id: "a", ip: "10.0.0.1", peak_tier: "Low", status: "resolved" }),
      incident({ id: "b", ip: "10.0.0.2", peak_tier: "Low", status: "pending" }),
    ]);
    localStorage.setItem("sentihealth.privacyMode", "0");
    render(<TriagePanel isAdmin hideLow />);
    expect(await screen.findByText("10.0.0.2")).toBeInTheDocument();
    expect(screen.queryByText("10.0.0.1")).toBeNull();
  });

  it("offers actions for the selected incident only and switches on click", async () => {
    serve([incident({ id: "a", ip: "10.0.0.1" }), incident({ id: "b", ip: "10.0.0.2", status: "resolved" })]);
    localStorage.setItem("sentihealth.privacyMode", "0");
    render(<TriagePanel isAdmin hideLow={false} />);
    await screen.findByText("10.0.0.1");
    expect(screen.getAllByRole("button", { name: /Benign \(b\)/ })).toHaveLength(1);
    expect(screen.getByRole("button", { name: /Approve \(y\)/ })).toBeInTheDocument();
    await userEvent.click(screen.getByText("10.0.0.2"));
    expect(screen.queryByRole("button", { name: /Approve \(y\)/ })).toBeNull();
    expect(screen.getAllByRole("button", { name: /Benign \(b\)/ })).toHaveLength(1);
  });

  it("labels an incident benign: posts the review and refreshes the queue", async () => {
    serve([incident()]);
    render(<TriagePanel isAdmin hideLow={false} />);
    await userEvent.click(await screen.findByRole("button", { name: /Benign \(b\)/ }));
    await waitFor(() => expect(apiJson).toHaveBeenCalledWith("/api/review", { incident_id: "i1", label: "benign" }));
    expect(toast.success).toHaveBeenCalledWith(expect.stringContaining("Labelled benign"));
    // a refresh follows the action
    const listCalls = apiJson.mock.calls.filter((c) => String(c[0]).startsWith("/api/incidents?"));
    expect(listCalls.length).toBeGreaterThanOrEqual(2);
  });

  it("labels an incident as a confirmed attack with the keyboard", async () => {
    serve([incident()]);
    render(<TriagePanel isAdmin hideLow={false} />);
    await screen.findByText(/Triage queue · 1 incident$/);
    await userEvent.keyboard("a");
    await waitFor(() => expect(apiJson).toHaveBeenCalledWith("/api/review", { incident_id: "i1", label: "attack" }));
  });

  it("reports a refused label with the server's message", async () => {
    apiJson.mockImplementation(async (path: string) =>
      String(path).startsWith("/api/incidents?")
        ? { ok: true, status: 200, data: { incidents: [incident()] } }
        : { ok: false, status: 500, data: { message: "Review store unavailable." } },
    );
    render(<TriagePanel isAdmin hideLow={false} />);
    await userEvent.click(await screen.findByRole("button", { name: /Confirm attack \(a\)/ }));
    await waitFor(() => expect(toast.error).toHaveBeenCalledWith("Review store unavailable."));
  });

  it("moves a labelled incident out of the queue, and can show it again", async () => {
    serve([incident({ id: "a", ip: "10.0.0.1", label: "benign" }), incident({ id: "b", ip: "10.0.0.2" })]);
    localStorage.setItem("sentihealth.privacyMode", "0");
    render(<TriagePanel isAdmin hideLow={false} />);
    await screen.findByText("10.0.0.2");
    expect(screen.queryByText("10.0.0.1")).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "show 1 reviewed" }));
    expect(screen.getByText("10.0.0.1")).toBeInTheDocument();
    expect(screen.getByText("labelled benign")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "hide 1 reviewed" })).toBeInTheDocument();
  });

  it("does not offer labels for an already labelled incident", async () => {
    serve([incident({ label: "attack" })]);
    render(<TriagePanel isAdmin hideLow={false} />);
    await userEvent.click(await screen.findByRole("button", { name: "show 1 reviewed" }));
    expect(screen.queryByRole("button", { name: /Benign \(b\)/ })).toBeNull();
    expect(screen.getByRole("button", { name: /Report \(r\)/ })).toBeInTheDocument();
  });

  it("refuses admin actions for a non-admin and sends nothing", async () => {
    serve([incident()]);
    render(<TriagePanel isAdmin={false} hideLow={false} />);
    await userEvent.click(await screen.findByRole("button", { name: /Benign \(b\)/ }));
    expect(toast.error).toHaveBeenCalledWith("Admin role required.");
    expect(apiJson.mock.calls.some((c) => c[0] === "/api/review")).toBe(false);
  });

  it("shows simulated incidents in demo mode and disables actions without calling the server", async () => {
    demo.mockReturnValue(true);
    apiJson.mockResolvedValue({ ok: true, status: 200, data: {} });
    localStorage.setItem("sentihealth.privacyMode", "0");
    render(<TriagePanel isAdmin hideLow={false} />);
    expect(screen.getByText("185.220.101.5")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Benign \(b\)/ }));
    expect(toast.info).toHaveBeenCalledWith("Demo mode: actions are disabled.");
    expect(apiJson).not.toHaveBeenCalled();
  });

  it("keeps showing the queue when a refresh is refused", async () => {
    apiJson.mockResolvedValue({ ok: false, status: 500, data: {} });
    render(<TriagePanel isAdmin hideLow={false} />);
    expect(await screen.findByText("No incidents yet.")).toBeInTheDocument();
  });

  it("shows only ten incidents until 'Show all' is pressed", async () => {
    serve(Array.from({ length: 12 }, (_, i) => incident({ id: `n${i}`, ip: `10.0.1.${i}` })));
    localStorage.setItem("sentihealth.privacyMode", "0");
    render(<TriagePanel isAdmin hideLow={false} />);
    await screen.findByText("10.0.1.0");
    expect(screen.queryByText("10.0.1.11")).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: /Show all 12 incidents \(2 more\)/ }));
    expect(screen.getByText("10.0.1.11")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Show the latest 10 only" })).toBeInTheDocument();
  });
});

describe("MaskedIp and PrivacyToggle", () => {
  it("reveals the real address on click and records the reveal in the audit chain", async () => {
    apiJson.mockResolvedValue({ ok: true, status: 200, data: {} });
    render(<MaskedIp ip="192.0.2.77" />);
    expect(screen.queryByText("192.0.2.77")).toBeNull();
    await userEvent.click(screen.getByRole("button"));
    expect(await screen.findByText("192.0.2.77")).toBeInTheDocument();
    expect(apiJson).toHaveBeenCalledWith("/api/audit/reveal", { identifier: "192.0.2.77", context: "dashboard" });
  });

  it("shows addresses in clear after the toggle is switched off", async () => {
    render(
      <>
        <PrivacyToggle />
        <MaskedIp ip="192.0.2.88" />
      </>,
    );
    expect(screen.queryByText("192.0.2.88")).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Pseudonymised" }));
    expect(await screen.findByText("192.0.2.88")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Identifiers visible" })).toBeInTheDocument();
  });
});

describe("ApiHealth", () => {
  it("shows checking, then reachable when /api/healthz answers", async () => {
    apiFetch.mockResolvedValue({ ok: true });
    render(<ApiHealth />);
    expect(screen.getByText("Checking the API…")).toBeInTheDocument();
    expect(await screen.findByText("API reachable")).toBeInTheDocument();
    expect(apiFetch).toHaveBeenCalledWith("/api/healthz");
  });

  it("shows unreachable on an error status", async () => {
    apiFetch.mockResolvedValue({ ok: false });
    render(<ApiHealth />);
    expect(await screen.findByText("API unreachable")).toBeInTheDocument();
  });

  it("shows unreachable when the request fails", async () => {
    apiFetch.mockRejectedValue(new Error("offline"));
    render(<ApiHealth />);
    expect(await screen.findByText("API unreachable")).toBeInTheDocument();
  });
});
