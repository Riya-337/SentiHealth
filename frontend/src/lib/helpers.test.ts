import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { appendEmergencyAudit, getEmergencyAudit, nowStamp, type EmergencyAuditEntry } from "./audit-log";
import { renderErrorPage } from "./error-page";
import { formatMTTR } from "./sentinel-data";
import { apiFetch, askTotp, ask, enterDemoMode, exitDemoMode, isDemoMode, isJsonResponse, apiJson } from "./api";

const entry = (n: number): EmergencyAuditEntry => ({ type: "Emergency Access", timestamp: `t${n}`, ip: "10.0.0.1", status: "Verified" });

afterEach(() => {
  sessionStorage.clear();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  document.body.innerHTML = "";
});

describe("formatMTTR", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-02T12:00:00Z"));
  });
  const ago = (s: number) => Date.now() - s * 1000;

  it("formats seconds, minutes and hours as HH:MM:SS", () => {
    expect(formatMTTR(ago(0))).toBe("00:00:00");
    expect(formatMTTR(ago(59))).toBe("00:00:59");
    expect(formatMTTR(ago(61))).toBe("00:01:01");
    expect(formatMTTR(ago(3661))).toBe("01:01:01");
  });

  it("never goes negative for a time in the future", () => {
    expect(formatMTTR(Date.now() + 60_000)).toBe("00:00:00");
  });

  it("keeps counting past a day", () => {
    expect(formatMTTR(ago(100 * 3600))).toBe("100:00:00");
  });
});

describe("audit log", () => {
  it("is empty when nothing was stored, and survives corrupt storage", () => {
    expect(getEmergencyAudit()).toEqual([]);
    sessionStorage.setItem("sentihealth.emergencyAudit", "{not json");
    expect(getEmergencyAudit()).toEqual([]);
  });

  it("puts the newest entry first", () => {
    appendEmergencyAudit(entry(1));
    appendEmergencyAudit(entry(2));
    expect(getEmergencyAudit().map((e) => e.timestamp)).toEqual(["t2", "t1"]);
  });

  it("keeps only the 50 most recent entries", () => {
    for (let i = 0; i < 55; i++) appendEmergencyAudit(entry(i));
    const list = getEmergencyAudit();
    expect(list).toHaveLength(50);
    expect(list[0].timestamp).toBe("t54");
    expect(list[49].timestamp).toBe("t5");
  });

  it("stamps time as YYYY-MM-DD HH:MM:SS", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date(2026, 0, 5, 3, 4, 9));
    expect(nowStamp()).toBe("2026-01-05 03:04:09");
  });
});

describe("error page", () => {
  it("is a complete page with a retry button and a way home", () => {
    const html = renderErrorPage();
    expect(html.startsWith("<!doctype html>")).toBe(true);
    expect(html).toContain("This page didn't load");
    expect(html).toContain("Try again");
    expect(html).toContain('href="/"');
  });
});

describe("api helpers", () => {
  it("enters and leaves demo mode, dropping any real session token", () => {
    sessionStorage.setItem("auth_token", "real");
    enterDemoMode();
    expect(isDemoMode()).toBe(true);
    expect(sessionStorage.getItem("auth_token")).toBeNull();
    expect(sessionStorage.getItem("is_admin")).toBe("1");
    exitDemoMode();
    expect(isDemoMode()).toBe(false);
  });

  it("recognises a JSON response by its content type", () => {
    expect(isJsonResponse(new Response("{}", { headers: { "content-type": "application/json; charset=utf-8" } }))).toBe(true);
    expect(isJsonResponse(new Response("<html>", { headers: { "content-type": "text/html" } }))).toBe(false);
    expect(isJsonResponse(new Response("x"))).toBe(false);
  });

  it("apiJson sends the bearer token and a JSON body, and defaults to POST only with a body", async () => {
    sessionStorage.setItem("auth_token", "tok");
    const f = vi.fn(async () => new Response(JSON.stringify({ success: true }), { status: 200 }));
    vi.stubGlobal("fetch", f);
    const r = await apiJson("/api/x", { a: 1 });
    expect(r).toEqual({ ok: true, status: 200, data: { success: true } });
    const init = (f.mock.calls[0] as unknown as [string, RequestInit])[1];
    expect(init.method).toBe("POST");
    expect(init.body).toBe('{"a":1}');
    expect(new Headers(init.headers).get("Authorization")).toBe("Bearer tok");
    await apiJson("/api/y");
    expect((f.mock.calls[1] as unknown as [string, RequestInit])[1].method).toBe("GET");
  });

  it("apiJson returns an empty data object when the body is not JSON", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("<html>", { status: 502 })));
    expect(await apiJson("/api/x")).toEqual({ ok: false, status: 502, data: {} });
  });

  it("apiFetch passes the request through to fetch", async () => {
    const f = vi.fn(async () => new Response("{}"));
    vi.stubGlobal("fetch", f);
    await apiFetch("/api/healthz");
    expect((f.mock.calls[0] as unknown as [string])[0]).toBe("/api/healthz");
  });
});

describe("ask dialog", () => {
  it("resolves with the typed values on Confirm", async () => {
    const p = ask("Snooze?", [{ label: "Hours", value: "4" }, { label: "Reason" }], "Snooze");
    const dialog = document.querySelector('[role="dialog"]')!;
    expect(dialog.textContent).toContain("Snooze?");
    const inputs = dialog.querySelectorAll("input");
    expect(inputs[0].value).toBe("4");
    inputs[1].value = "known";
    (Array.from(dialog.querySelectorAll("button")).find((b) => b.textContent === "Snooze") as HTMLButtonElement).click();
    expect(await p).toEqual(["4", "known"]);
    expect(document.querySelector('[role="dialog"]')).toBeNull();
  });

  it("resolves null on Cancel and on Escape", async () => {
    const a = ask("T", [{ label: "x" }]);
    (Array.from(document.querySelectorAll("button")).find((b) => b.textContent === "Cancel") as HTMLButtonElement).click();
    expect(await a).toBeNull();
    const b = ask("T", [{ label: "x" }]);
    document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
    expect(await b).toBeNull();
  });

  it("askTotp accepts a code of six or more characters and rejects a short one", async () => {
    const run = async (value: string) => {
      const p = askTotp("Approve");
      const input = document.querySelector("input") as HTMLInputElement;
      input.value = value;
      (Array.from(document.querySelectorAll("button")).find((b) => b.textContent === "Confirm") as HTMLButtonElement).click();
      return p;
    };
    expect(await run(" 123456 ")).toBe("123456");
    expect(await run("123")).toBeNull();
  });
});
