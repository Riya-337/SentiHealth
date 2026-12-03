import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const apiFetch = vi.fn();
vi.mock("@/lib/api", () => ({ apiFetch: (...a: unknown[]) => apiFetch(...a), authToken: () => "tok" }));

import { ApprovedUsers, EnrolDialog } from "./EnrolDialog";

const enrol = { otpauth_uri: "otpauth://totp/x", qr_svg: '<svg data-testid="qr"></svg>', backup_codes: ["11111111", "22222222"], totp_secret: "SECRETKEY" };
const res = (status: number, body: unknown) => Promise.resolve({ ok: status < 400, status, json: async () => body });

beforeEach(() => apiFetch.mockReset());

describe("EnrolDialog", () => {
  it("shows the QR, the manual key and the backup codes, and closes on Escape", async () => {
    const onClose = vi.fn();
    render(<EnrolDialog username="xyz" enrol={enrol} title="Account approved: scan this QR" onClose={onClose} />);
    const dialog = screen.getByRole("dialog", { name: /scan this QR/ });
    expect(within(dialog).getByTestId("qr")).toBeInTheDocument();
    expect(within(dialog).getByText("SECRETKEY")).toBeInTheDocument();
    expect(within(dialog).getByText("11111111")).toBeInTheDocument();
    expect(within(dialog).getByText(/xyz/)).toBeInTheDocument();
    await userEvent.keyboard("{Escape}");
    expect(onClose).toHaveBeenCalled();
  });
});

describe("ApprovedUsers", () => {
  const rows = [
    { username: "admin", role: "admin", status: "approved" },
    { username: "xyz", role: "user", status: "approved" },
    { username: "newbie", role: "user", status: "pending" },
  ];

  it("lists only approved accounts", async () => {
    apiFetch.mockResolvedValue(await res(200, rows));
    render(<ApprovedUsers />);
    expect(await screen.findByText("xyz")).toBeInTheDocument();
    expect(screen.getAllByText("admin").length).toBeGreaterThan(0);   // the user name and the role label
    expect(screen.queryByText("newbie")).not.toBeInTheDocument();
  });

  it("picks up an account approved after the page opened, without a reload", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      let list = [rows[0], rows[1]];
      apiFetch.mockImplementation(() => res(200, list));
      render(<ApprovedUsers />);
      expect(await screen.findByText("xyz")).toBeInTheDocument();
      expect(screen.queryByText("abc")).not.toBeInTheDocument();
      list = [...list, { username: "abc", role: "user", status: "approved" }];      // approved in the meantime
      await vi.advanceTimersByTimeAsync(8500);
      expect(await screen.findByText("abc")).toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });

  it("asks for confirmation, resets, and shows the new QR once", async () => {
    apiFetch.mockImplementation((path: unknown) => (String(path).endsWith("/mfa/reset") ? res(200, { success: true, username: "xyz", ...enrol }) : res(200, rows)));
    render(<ApprovedUsers />);
    const row = (await screen.findByText("xyz")).closest("li") as HTMLElement;
    await userEvent.click(within(row).getByRole("button", { name: /reset authenticator/i }));
    expect(apiFetch).not.toHaveBeenCalledWith(expect.stringContaining("mfa/reset"), expect.anything());   // nothing sent before confirming
    await userEvent.click(within(row).getByRole("button", { name: /yes, reset/i }));
    expect(await screen.findByRole("dialog", { name: /new authenticator/i })).toBeInTheDocument();
    expect(apiFetch).toHaveBeenCalledWith("/api/admin/users/xyz/mfa/reset", expect.objectContaining({ method: "POST" }));
  });

  it("can be cancelled without calling the server", async () => {
    apiFetch.mockResolvedValue(await res(200, rows));
    render(<ApprovedUsers />);
    const row = (await screen.findByText("xyz")).closest("li") as HTMLElement;
    await userEvent.click(within(row).getByRole("button", { name: /reset authenticator/i }));
    await userEvent.click(within(row).getByRole("button", { name: /cancel/i }));
    expect(within(row).getByRole("button", { name: /reset authenticator/i })).toBeInTheDocument();
    expect(apiFetch).toHaveBeenCalledTimes(1);                         // only the list
  });

  it("shows the server's message when the reset is refused", async () => {
    apiFetch.mockImplementation((path: unknown) => (String(path).endsWith("/mfa/reset") ? res(404, { message: "User not found." }) : res(200, rows)));
    render(<ApprovedUsers />);
    const row = (await screen.findByText("xyz")).closest("li") as HTMLElement;
    await userEvent.click(within(row).getByRole("button", { name: /reset authenticator/i }));
    await userEvent.click(within(row).getByRole("button", { name: /yes, reset/i }));
    await waitFor(() => expect(screen.getByText("User not found.")).toBeInTheDocument());
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });
});
