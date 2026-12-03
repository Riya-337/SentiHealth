import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const navigate = vi.fn();
const router = { navigate };  // stable identity, like the real router
vi.mock("@tanstack/react-router", () => ({
  createFileRoute: () => (opts: object) => opts,
  useRouter: () => router,
}));

import { Route } from "./setup";

const Setup = (Route as unknown as { component: () => React.ReactElement }).component;

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

function server(status: () => Response | Promise<Response>, complete?: (init?: RequestInit) => Response | Promise<Response>) {
  const f = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === "/api/setup/status") return status();
    if (url === "/api/setup/complete" && complete) return complete(init);
    throw new Error(`unexpected ${url}`);
  });
  vi.stubGlobal("fetch", f);
  return f;
}

const enrolment = {
  success: true,
  otpauth_uri: "otpauth://totp/x",
  qr_svg: '<svg data-testid="qr"></svg>',
  backup_codes: ["AAAA-1111", "BBBB-2222"],
  totp_secret: "JBSWY3DPEHPK3PXP",
};

async function fill(code: string, pw: string, again: string) {
  const [c, p, r] = [
    screen.getByPlaceholderText(/Setup code/),
    screen.getByPlaceholderText(/New admin password/),
    screen.getByPlaceholderText("Repeat the password"),
  ];
  if (code) await userEvent.type(c, code);
  if (pw) await userEvent.type(p, pw);
  if (again) await userEvent.type(r, again);
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
}

beforeEach(() => navigate.mockReset());
afterEach(() => vi.unstubAllGlobals());

describe("setup wizard", () => {
  it("says it is checking, then offers the form when setup is needed", async () => {
    server(() => json({ needs_setup: true }));
    render(<Setup />);
    expect(screen.getByText("Checking the server…")).toBeInTheDocument();
    expect(await screen.findByPlaceholderText(/Setup code/)).toBeInTheDocument();
  });

  it("links back to login when setup is already complete", async () => {
    server(() => json({ needs_setup: false }));
    render(<Setup />);
    expect(await screen.findByText("Setup is already complete on this installation.")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Go to login" }));
    expect(navigate).toHaveBeenCalledWith({ to: "/" });
  });

  it("explains how to start the server when it cannot be reached", async () => {
    server(() => {
      throw new Error("down");
    });
    render(<Setup />);
    expect(await screen.findByText(/security server is not reachable/)).toBeInTheDocument();
  });

  it("requires the setup code before anything is sent", async () => {
    const f = server(() => json({ needs_setup: true }));
    render(<Setup />);
    await screen.findByPlaceholderText(/Setup code/);
    await fill("", "a-long-password-1", "a-long-password-1");
    expect(screen.getByText("Enter the setup code from the server console.")).toBeInTheDocument();
    expect(f).toHaveBeenCalledTimes(1);
  });

  it("rejects a password shorter than 12 characters", async () => {
    const f = server(() => json({ needs_setup: true }));
    render(<Setup />);
    await screen.findByPlaceholderText(/Setup code/);
    await fill("CODE", "short-pw", "short-pw");
    expect(screen.getByText("Use at least 12 characters.")).toBeInTheDocument();
    expect(f).toHaveBeenCalledTimes(1);
  });

  it("accepts exactly 12 characters", async () => {
    const f = server(() => json({ needs_setup: true }), () => json(enrolment));
    render(<Setup />);
    await screen.findByPlaceholderText(/Setup code/);
    await fill("CODE", "123456789012", "123456789012");
    expect(await screen.findByText(/Step 2 of 3/)).toBeInTheDocument();
    expect(f).toHaveBeenCalledTimes(2);
  });

  it("rejects two different passwords", async () => {
    const f = server(() => json({ needs_setup: true }));
    render(<Setup />);
    await screen.findByPlaceholderText(/Setup code/);
    await fill("CODE", "a-long-password-1", "a-long-password-2");
    expect(screen.getByText("The two passwords differ.")).toBeInTheDocument();
    expect(f).toHaveBeenCalledTimes(1);
  });

  it("sends the trimmed setup code and the password, then shows the QR code, key and backup codes", async () => {
    const f = server(() => json({ needs_setup: true }), () => json(enrolment));
    render(<Setup />);
    await screen.findByPlaceholderText(/Setup code/);
    await fill("  CODE-9  ", "a-long-password-1", "a-long-password-1");

    expect(await screen.findByText(/Step 2 of 3: scan this QR code/)).toBeInTheDocument();
    expect(screen.getByTestId("qr")).toBeInTheDocument();
    expect(screen.getByText("JBSWY3DPEHPK3PXP")).toBeInTheDocument();
    expect(screen.getByText(/Step 3 of 3/)).toBeInTheDocument();
    expect(screen.getByText("AAAA-1111")).toBeInTheDocument();
    expect(screen.getByText("BBBB-2222")).toBeInTheDocument();
    expect(screen.queryByPlaceholderText(/Setup code/)).toBeNull();

    const call = f.mock.calls.find((c) => String(c[0]) === "/api/setup/complete")!;
    expect(JSON.parse(String(call[1]?.body))).toEqual({ password: "a-long-password-1", setup_token: "CODE-9" });

    await userEvent.click(screen.getByRole("button", { name: /Done — go to login/ }));
    expect(navigate).toHaveBeenCalledWith({ to: "/" });
  });

  it("shows the server's refusal, for example a wrong setup code", async () => {
    server(() => json({ needs_setup: true }), () => json({ success: false, message: "Wrong setup code." }, 403));
    render(<Setup />);
    await screen.findByPlaceholderText(/Setup code/);
    await fill("BAD", "a-long-password-1", "a-long-password-1");
    expect(await screen.findByText("Wrong setup code.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Continue" })).toBeEnabled();
  });

  it("falls back to a generic failure message and handles a network error", async () => {
    server(() => json({ needs_setup: true }), () => json({ success: false }, 500));
    const { unmount } = render(<Setup />);
    await screen.findByPlaceholderText(/Setup code/);
    await fill("CODE", "a-long-password-1", "a-long-password-1");
    expect(await screen.findByText("Setup failed.")).toBeInTheDocument();
    unmount();

    server(() => json({ needs_setup: true }), () => {
      throw new Error("offline");
    });
    render(<Setup />);
    await screen.findByPlaceholderText(/Setup code/);
    await fill("CODE", "a-long-password-1", "a-long-password-1");
    await waitFor(() => expect(screen.getByText("Cannot reach the security server.")).toBeInTheDocument());
  });

  it("downloads the backup codes as a text file", async () => {
    server(() => json({ needs_setup: true }), () => json(enrolment));
    const createObjectURL = vi.fn(() => "blob:codes");
    const revokeObjectURL = vi.fn();
    Object.assign(URL, { createObjectURL, revokeObjectURL });
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    render(<Setup />);
    await screen.findByPlaceholderText(/Setup code/);
    await fill("CODE", "a-long-password-1", "a-long-password-1");
    await userEvent.click(await screen.findByRole("button", { name: /Download codes/ }));
    expect(click).toHaveBeenCalled();
    const blob = (createObjectURL.mock.calls[0] as unknown as [Blob])[0];
    const text = await new Promise<string>((res) => {
      const r = new FileReader();
      r.onload = () => res(String(r.result));
      r.readAsText(blob);
    });
    expect(text).toContain("AAAA-1111\nBBBB-2222");
    expect(revokeObjectURL).toHaveBeenCalledWith("blob:codes");
  });
});
