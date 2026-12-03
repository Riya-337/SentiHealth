import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const navigate = vi.fn();
const router = { navigate };  // stable identity, like the real router
vi.mock("@tanstack/react-router", () => ({
  createFileRoute: () => (opts: object) => opts,
  useRouter: () => router,
  Link: ({ children }: { children: React.ReactNode }) => <a>{children}</a>,
}));

import { Route } from "./index";

const LoginPage = (Route as unknown as { component: () => React.ReactElement }).component;

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

type Handler = (url: string, init?: RequestInit) => Response | Promise<Response>;
function mockServer(handlers: Record<string, Handler>) {
  const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const h = handlers[url];
    if (!h) throw new Error(`unexpected fetch ${url}`);
    return h(url, init);
  });
  vi.stubGlobal("fetch", fn);
  return fn;
}

const setupDone = () => json({ needs_setup: false });

async function signIn(user: string, pass: string) {
  await userEvent.type(screen.getByPlaceholderText("Enter Admin or User ID"), user);
  await userEvent.type(screen.getByPlaceholderText("Enter Security Key"), pass);
  await userEvent.click(screen.getByRole("button", { name: /login/i }));
}

beforeEach(() => {
  // jsdom has no layout, so scrollIntoView does not exist
  Element.prototype.scrollIntoView = vi.fn();
  navigate.mockReset();
  sessionStorage.clear();
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("login page", () => {
  it("reads the connection box after mount: localhost is labelled as this computer only", async () => {
    mockServer({ "/api/setup/status": setupDone });
    render(<LoginPage />);
    expect(await screen.findByText("THIS COMPUTER ONLY (HTTP)")).toBeInTheDocument();
  });

  it("labels a plain-HTTP page on a real host as not encrypted", async () => {
    mockServer({ "/api/setup/status": setupDone });
    const original = window.location;
    Object.defineProperty(window, "location", { value: { ...original, protocol: "http:", hostname: "sentinel.example.org" }, configurable: true });
    try {
      render(<LoginPage />);
      expect(await screen.findByText(/NOT ENCRYPTED \(HTTP\)/)).toBeInTheDocument();
    } finally {
      Object.defineProperty(window, "location", { value: original, configurable: true });
    }
  });

  it("labels an HTTPS page as TLS encrypted", async () => {
    mockServer({ "/api/setup/status": setupDone });
    const original = window.location;
    Object.defineProperty(window, "location", { value: { ...original, protocol: "https:", hostname: "sentinel.example.org" }, configurable: true });
    try {
      render(<LoginPage />);
      expect(await screen.findByText("TLS ENCRYPTED (HTTPS)")).toBeInTheDocument();
    } finally {
      Object.defineProperty(window, "location", { value: original, configurable: true });
    }
  });

  it("sends a first-run installation to the setup wizard", async () => {
    mockServer({ "/api/setup/status": () => json({ needs_setup: true }) });
    render(<LoginPage />);
    await waitFor(() => expect(navigate).toHaveBeenCalledWith({ to: "/setup" }));
  });

  it("stays on the login page when setup is complete", async () => {
    const f = mockServer({ "/api/setup/status": setupDone });
    render(<LoginPage />);
    await waitFor(() => expect(f).toHaveBeenCalled());
    expect(navigate).not.toHaveBeenCalled();
    expect(screen.getByRole("button", { name: /login/i })).toBeInTheDocument();
  });

  it("does not send anything when a field is empty", async () => {
    const f = mockServer({ "/api/setup/status": setupDone });
    render(<LoginPage />);
    await waitFor(() => expect(f).toHaveBeenCalledTimes(1));
    await userEvent.type(screen.getByPlaceholderText("Enter Admin or User ID"), "alice");
    await userEvent.click(screen.getByRole("button", { name: /login/i }));
    expect(f).toHaveBeenCalledTimes(1);
  });

  it("toggles the security key between hidden and visible", async () => {
    mockServer({ "/api/setup/status": setupDone });
    render(<LoginPage />);
    const key = screen.getByPlaceholderText("Enter Security Key");
    expect(key).toHaveAttribute("type", "password");
    await userEvent.click(screen.getByRole("button", { name: "Show key" }));
    expect(key).toHaveAttribute("type", "text");
    expect(screen.getByRole("button", { name: "Hide key" })).toBeInTheDocument();
  });

  it("posts the trimmed credentials and moves to the admin MFA step", async () => {
    const f = mockServer({
      "/api/setup/status": setupDone,
      "/api/auth/login": () => json({ success: true, is_admin: true }),
    });
    render(<LoginPage />);
    await signIn(" admin ", "pw-secret");
    expect(await screen.findByText("Admin MFA Verification")).toBeInTheDocument();
    const call = f.mock.calls.find((c) => String(c[0]) === "/api/auth/login")!;
    expect(JSON.parse(String(call[1]?.body))).toEqual({ username: "admin", password: "pw-secret" });
    expect(screen.getByRole("button", { name: /verify access/i })).toBeDisabled();
  });

  it("asks an ordinary user for the user verification step", async () => {
    mockServer({ "/api/setup/status": setupDone, "/api/auth/login": () => json({ success: true, is_admin: false }) });
    render(<LoginPage />);
    await signIn("nurse", "pw");
    expect(await screen.findByText("User Security Verification")).toBeInTheDocument();
  });

  it("shows the server's message when the credentials are refused", async () => {
    mockServer({ "/api/setup/status": setupDone, "/api/auth/login": () => json({ success: false, message: "Wrong password." }, 401) });
    render(<LoginPage />);
    await signIn("admin", "bad");
    expect(await screen.findByText("Wrong password.")).toBeInTheDocument();
    expect(screen.queryByText("Admin MFA Verification")).toBeNull();
  });

  it("falls back to a generic message when the refusal carries none", async () => {
    mockServer({ "/api/setup/status": setupDone, "/api/auth/login": () => json({ success: false }, 401) });
    render(<LoginPage />);
    await signIn("admin", "bad");
    expect(await screen.findByText("Invalid username or password.")).toBeInTheDocument();
  });

  it("locks the form after three failed attempts", async () => {
    mockServer({ "/api/setup/status": setupDone, "/api/auth/login": () => json({ success: false, message: "No." }, 401) });
    render(<LoginPage />);
    await signIn("admin", "bad");
    await screen.findByText("No.");
    for (let i = 0; i < 2; i++) await userEvent.click(screen.getByRole("button", { name: /login/i }));
    expect(await screen.findByText(/LOCKED · \d+s/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /locked/i })).toBeDisabled();
  });

  it("says the server is unreachable and offers the labelled demo when fetch fails", async () => {
    mockServer({
      "/api/setup/status": setupDone,
      "/api/auth/login": () => {
        throw new Error("network down");
      },
    });
    render(<LoginPage />);
    await signIn("admin", "pw");
    expect(await screen.findByText("Cannot reach the SentiHealth security server.")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /open demo instead/i }));
    expect(sessionStorage.getItem("sentihealth.demo")).toBe("1");
    expect(sessionStorage.getItem("auth_token")).toBeNull();
    expect(navigate).toHaveBeenCalledWith({ to: "/dashboard" });
  });

  it("treats an HTML (non-JSON) answer as an offline backend", async () => {
    mockServer({
      "/api/setup/status": setupDone,
      "/api/auth/login": () => new Response("<html>404</html>", { status: 404, headers: { "content-type": "text/html" } }),
    });
    render(<LoginPage />);
    await signIn("admin", "pw");
    expect(await screen.findByText("Cannot reach the SentiHealth security server.")).toBeInTheDocument();
  });

  it("registers a new account through the Create Account tab", async () => {
    const f = mockServer({
      "/api/setup/status": setupDone,
      "/api/auth/register": () => json({ success: true, message: "Request sent for approval." }),
    });
    render(<LoginPage />);
    await userEvent.click(screen.getByRole("button", { name: "Create Account" }));
    await userEvent.type(screen.getByPlaceholderText("Enter a new username"), "newbie");
    await userEvent.type(screen.getByPlaceholderText("Enter a strong password"), "longenough");
    await userEvent.click(screen.getByRole("button", { name: /submit request/i }));
    expect(await screen.findByText("Request sent for approval.")).toBeInTheDocument();
    expect(f.mock.calls.some((c) => String(c[0]) === "/api/auth/register")).toBe(true);
    expect(screen.getByPlaceholderText("Enter a new username")).toHaveValue("");
  });

  it("shows a registration failure message", async () => {
    mockServer({ "/api/setup/status": setupDone, "/api/auth/register": () => json({ success: false, message: "Username taken." }, 409) });
    render(<LoginPage />);
    await userEvent.click(screen.getByRole("button", { name: "Create Account" }));
    await userEvent.type(screen.getByPlaceholderText("Enter a new username"), "taken");
    await userEvent.type(screen.getByPlaceholderText("Enter a strong password"), "longenough");
    await userEvent.click(screen.getByRole("button", { name: /submit request/i }));
    expect(await screen.findByText("Username taken.")).toBeInTheDocument();
  });

  it("shows the suspended card when a lockout is remembered for this session", async () => {
    sessionStorage.setItem("emergencyAccessLocked", "true");
    mockServer({ "/api/setup/status": setupDone });
    render(<LoginPage />);
    expect(await screen.findByText("Access Suspended")).toBeInTheDocument();
    expect(screen.getByText("Security team has been notified.")).toBeInTheDocument();
  });
});

describe("OTP step", () => {
  async function reachOtp(isAdmin: boolean, verify: Handler) {
    mockServer({
      "/api/setup/status": setupDone,
      "/api/auth/login": () => json({ success: true, is_admin: isAdmin }),
      "/api/auth/verify-otp": verify,
    });
    render(<LoginPage />);
    await signIn("admin", "pw");
    await screen.findByText(isAdmin ? "Admin MFA Verification" : "User Security Verification");
  }
  const codeBox = () => screen.getByPlaceholderText("6-digit code");

  it("keeps digits only, at most eight, and enables verify at six or eight digits", async () => {
    await reachOtp(true, () => json({ success: false }));
    await userEvent.type(codeBox(), "12ab34-5678-99");
    expect(codeBox()).toHaveValue("12345678");
    expect(screen.getByRole("button", { name: /verify access/i })).toBeEnabled();
    await userEvent.clear(codeBox());
    await userEvent.type(codeBox(), "1234567");                     // seven digits is neither code
    expect(screen.getByRole("button", { name: /verify access/i })).toBeDisabled();
    await userEvent.type(codeBox(), "8");
    expect(screen.getByRole("button", { name: /verify access/i })).toBeEnabled();
  });

  it("sends an 8-digit backup code whole (it used to be cut to six digits and always refused)", async () => {
    const calls: string[] = [];
    await reachOtp(true, (_url, init) => {
      calls.push(String(JSON.parse(String(init?.body ?? "{}")).code));
      return json({ success: true, token: "tok-2", is_admin: true, client_ip: "10.1.2.3" });
    });
    await userEvent.type(codeBox(), "12345678");
    await userEvent.click(screen.getByRole("button", { name: /verify access/i }));
    await waitFor(() => expect(calls).toContain("12345678"));
  });

  it("stores the token and moves to the dashboard after a correct code", async () => {
    await reachOtp(true, () => json({ success: true, token: "tok-1", is_admin: true, client_ip: "10.1.2.3" }));
    await userEvent.type(codeBox(), "123456");
    await userEvent.click(screen.getByRole("button", { name: /verify access/i }));
    expect(await screen.findByText("Access Authorized")).toBeInTheDocument();
    expect(sessionStorage.getItem("auth_token")).toBe("tok-1");
    expect(sessionStorage.getItem("is_admin")).toBe("1");
    await waitFor(() => expect(navigate).toHaveBeenCalledWith({ to: "/dashboard" }), { timeout: 3000 });
  });

  it("does not open the dashboard without a token even if success is claimed", async () => {
    await reachOtp(false, () => json({ success: true }));
    await userEvent.type(codeBox(), "123456");
    await userEvent.click(screen.getByRole("button", { name: /verify access/i }));
    expect(await screen.findByText("Incorrect code. 2 attempts remaining.")).toBeInTheDocument();
    expect(sessionStorage.getItem("auth_token")).toBeNull();
  });

  it("counts down attempts and suspends access after three wrong codes", async () => {
    await reachOtp(true, () => json({ success: false }, 401));
    for (const left of ["2 attempts", "1 attempt"]) {
      await userEvent.type(codeBox(), "000000");
      await userEvent.click(screen.getByRole("button", { name: /verify access/i }));
      expect(await screen.findByText(new RegExp(`Incorrect code. ${left} remaining.`))).toBeInTheDocument();
    }
    await userEvent.type(codeBox(), "000000");
    await userEvent.click(screen.getByRole("button", { name: /verify access/i }));
    expect(await screen.findByText("Access Suspended")).toBeInTheDocument();
    expect(sessionStorage.getItem("emergencyAccessLocked")).toBe("true");
  });

  it("reports an unreachable MFA server", async () => {
    await reachOtp(true, () => {
      throw new Error("down");
    });
    await userEvent.type(codeBox(), "123456");
    await userEvent.click(screen.getByRole("button", { name: /verify access/i }));
    expect(await screen.findByText("MFA server unreachable.")).toBeInTheDocument();
  });
});
