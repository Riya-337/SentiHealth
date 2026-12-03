import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, afterEach, describe, expect, it, vi } from "vitest";

const demo = vi.hoisted(() => ({ on: false }));
const routes = vi.hoisted(() => ({ handler: null as null | ((path: string) => unknown) }));

vi.mock("@tanstack/react-router", () => ({
  Link: ({ children }: { children: React.ReactNode }) => <a>{children}</a>,
}));
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() }, Toaster: () => null }));
vi.mock("@/lib/api", () => ({
  isDemoMode: () => demo.on,
  exitDemoMode: vi.fn(),
  askTotp: vi.fn(),
  ask: vi.fn(),
  authToken: () => "tok",
  openStream: () => ({ addEventListener: vi.fn(), close: vi.fn(), onerror: null }),
  apiFetch: async (path: string) => {
    const body = routes.handler?.(path);
    if (body instanceof Error) throw body;
    if (body === undefined) return new Response("{}", { status: 404, headers: { "content-type": "application/json" } });
    return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
  },
  apiJson: async (path: string) => {
    const body = routes.handler?.(path);
    if (body === undefined || body instanceof Error) return { ok: false, status: 500, data: {} };
    return { ok: true, status: 200, data: body };
  },
}));

import { Dashboard } from "./Dashboard";

const safety = {
  deception_enabled: true,
  gate: { alpha_noise: 0.01, alpha_full: 0.002, n_cal: 5000, roles: 12, active: true, sessions_needed: 99 },
  fail_safe: false,
  never_deceived: { safe_vlans: ["clinical"], allowlisted: 2 },
  live: { flagged: 3, none: 2, noise_only: 1, full: 0 },
  benchmark: null,
};

const threat = {
  ip: "203.0.113.50",
  tier: "High",
  score: 0.93,
  timestamp: "2026-12-02 10:00:00",
  action: "blocked",
  reason: "Failed logins far above normal.",
};

function status(over: object = {}) {
  return {
    status: "THREAT",
    blockchain_status: "INTACT",
    blocked_count: 1,
    total_threat_count: 1,
    all_tier_counts: { High: 1, Medium: 0, Low: 0 },
    threats: [threat],
    ...over,
  };
}

function serve(over: Record<string, unknown> = {}) {
  routes.handler = (path) => {
    const key = path.split("?")[0];
    if (key in over) return over[key];
    if (key === "/api/status") return status();
    if (key === "/api/deception/safety") return safety;
    if (key === "/api/incidents") return { incidents: [] };
    if (key === "/api/metrics") return [];
    if (key === "/api/healthz") return { ok: true };
    return undefined;
  };
}

function login(admin = false) {
  sessionStorage.setItem("auth_token", "tok");
  sessionStorage.setItem("is_admin", admin ? "1" : "0");
}

beforeEach(() => {
  sessionStorage.clear();
  localStorage.setItem("sentihealth.privacyMode", "0");
  demo.on = false;
  window.location.hash = "";
  // jsdom lacks these; the charts and the log pane need them
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
  Element.prototype.scrollIntoView = vi.fn();
});
afterEach(() => {
  vi.unstubAllGlobals();
  routes.handler = null;
});

describe("Dashboard", () => {
  it("shows the verifying screen, then the operations page with the safety card, triage and footer", async () => {
    login();
    serve();
    render(<Dashboard />);
    expect(await screen.findByText("Triage queue · 0 incidents")).toBeInTheDocument();
    expect(screen.getByText("≤ 1.0 %")).toBeInTheDocument();
    expect(await screen.findByText(/SentiHealth · AI-Powered Healthcare Cybersecurity Monitoring/)).toBeInTheDocument();
    expect(screen.queryByText("Verifying secure authorization...")).toBeNull();
    expect(screen.getAllByRole("navigation", { name: "Dashboard pages" }).length).toBeGreaterThan(0);
  });

  it("renders the live status and the recent threat from the server", async () => {
    login();
    serve();
    render(<Dashboard />);
    expect(await screen.findByText("THREAT")).toBeInTheDocument();
    expect(await screen.findByText("203.0.113.50")).toBeInTheDocument();
    expect(screen.getByText(/Recent Threat Detections \(Last 10\)/)).toBeInTheDocument();
  });

  it("shows a lockdown status when the server reports one", async () => {
    login();
    serve({ "/api/status": status({ status: "LOCKDOWN" }) });
    render(<Dashboard />);
    expect(await screen.findByText("LOCKDOWN")).toBeInTheDocument();
  });

  it("warns when the audit ledger is not intact", async () => {
    login();
    serve({ "/api/status": status({ blockchain_status: "COMPROMISED" }) });
    render(<Dashboard />);
    expect(await screen.findByText("Ledger integrity compromised")).toBeInTheDocument();
  });

  it("shows the empty/normal state when no threats exist", async () => {
    login();
    serve({ "/api/status": status({ status: "NORMAL", threats: [], blocked_count: 0, total_threat_count: 0, all_tier_counts: { High: 0, Medium: 0, Low: 0 } }) });
    render(<Dashboard />);
    expect(await screen.findByText("NORMAL")).toBeInTheDocument();
    expect(screen.queryByText("203.0.113.50")).toBeNull();
  });

  it("does not crash when the status call fails: the page still renders with no invented events", async () => {
    login();
    serve({ "/api/status": new Error("backend down") });
    render(<Dashboard />);
    expect(await screen.findByText("Triage queue · 0 incidents")).toBeInTheDocument();
    expect(screen.queryByText("203.0.113.50")).toBeNull();
  });

  it("shows the safety card's error state when the safety endpoint is unavailable", async () => {
    login();
    serve({ "/api/deception/safety": undefined });
    render(<Dashboard />);
    expect(await screen.findByText("Triage queue · 0 incidents")).toBeInTheDocument();
    expect(screen.queryByText("≤ 1.0 %")).toBeNull();
  });

  it("shows the API health in the sidebar", async () => {
    login();
    serve();
    render(<Dashboard />);
    expect(await screen.findByText("API reachable")).toBeInTheDocument();
  });

  it("offers the Admin console only to administrators", async () => {
    login(false);
    serve();
    const { unmount } = render(<Dashboard />);
    await screen.findByText("Triage queue · 0 incidents");
    expect(screen.queryByRole("button", { name: /Admin console/ })).toBeNull();
    unmount();

    login(true);
    render(<Dashboard />);
    await screen.findByText("Triage queue · 0 incidents");
    expect(screen.getAllByRole("button", { name: /Admin console/ }).length).toBeGreaterThan(0);
  });

  it("switches page and remembers it in the URL hash", async () => {
    login();
    serve();
    render(<Dashboard />);
    await screen.findByText("Triage queue · 0 incidents");
    await userEvent.click(screen.getAllByRole("button", { name: /Models & Research/ })[0]);
    expect(window.location.hash).toBe("#models");
    expect(screen.queryByText("Triage queue · 0 incidents")).toBeNull();
  });

  it("opens on the page named in the URL hash", async () => {
    login();
    serve();
    window.location.hash = "#models";
    render(<Dashboard />);
    await waitFor(() => expect(screen.queryByText("Triage queue · 0 incidents")).toBeNull());
    const nav = screen.getAllByRole("navigation", { name: "Dashboard pages" })[0];
    expect(within(nav).getByRole("button", { name: /Models & Research/ })).toHaveAttribute("aria-current", "page");
  });

  it("sends a visitor without a session back to the login page", async () => {
    serve();
    const original = window.location;
    const loc = { ...original, href: "http://localhost/dashboard", hash: "" };
    Object.defineProperty(window, "location", { value: loc, configurable: true });
    try {
      render(<Dashboard />);
      await waitFor(() => expect(loc.href).toBe("/"));
      expect(screen.getByText("Verifying secure authorization...")).toBeInTheDocument();
    } finally {
      Object.defineProperty(window, "location", { value: original, configurable: true });
    }
  });

  it("labels demo mode clearly with a banner and an exit button", async () => {
    demo.on = true;
    serve();
    render(<Dashboard />);
    expect(await screen.findByText(/DEMO MODE: simulated threats/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Exit demo" })).toBeInTheDocument();
  });

  it("does not show the demo banner for a real session", async () => {
    login();
    serve();
    render(<Dashboard />);
    await screen.findByText("Triage queue · 0 incidents");
    expect(screen.queryByText(/DEMO MODE/)).toBeNull();
  });
});
