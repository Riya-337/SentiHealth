import { afterEach, describe, expect, it } from "vitest";
import { apiUrl, authToken, isDemoMode } from "./api";

afterEach(() => sessionStorage.clear());

describe("api helpers", () => {
  it("keeps API paths relative when no backend address is configured", () => {
    expect(apiUrl("/api/status")).toBe("/api/status");
  });

  it("reads the session token from sessionStorage and is empty without one", () => {
    expect(authToken()).toBe("");
    sessionStorage.setItem("auth_token", "abc");
    expect(authToken()).toBe("abc");
  });

  it("is in demo mode only after the demo was explicitly opened", () => {
    expect(isDemoMode()).toBe(false);
    sessionStorage.setItem("sentihealth.demo", "1");
    expect(isDemoMode()).toBe(true);
  });
});
