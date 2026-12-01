/**
 * Where the Flask backend (api/dashboard.py) lives, and the explicit demo mode.
 *
 * - Local development: leave VITE_API_BASE_URL unset. Calls go to /api/... and the Vite dev server
 *   proxies them to Flask on localhost:5001 (see vite.config.ts).
 * - Deployed frontend (Vercel): set VITE_API_BASE_URL to the backend's public URL, for example the
 *   ngrok address printed by `python3 api/dashboard.py`, then redeploy (Vite bakes it in at build time).
 *
 * Demo mode is only entered when the user presses "Open demo". It shows simulated data with a visible
 * banner and never pretends to be logged in to the real backend.
 */

const BASE = String(import.meta.env.VITE_API_BASE_URL ?? "")
  .trim()
  .replace(/\/+$/, "");

export function apiUrl(path: string): string {
  return `${BASE}${path}`;
}

export function authToken(): string {
  return typeof window !== "undefined" ? (sessionStorage.getItem("auth_token") ?? "") : "";
}

export function apiFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  // Free ngrok tunnels answer browser requests with a warning page unless this header is sent.
  if (BASE) headers.set("ngrok-skip-browser-warning", "1");
  return fetch(apiUrl(path), { ...init, headers });
}

/** Authenticated JSON request helper. */
export async function apiJson<T = Record<string, unknown>>(
  path: string,
  body?: unknown,
  method: "POST" | "DELETE" | "GET" = body === undefined ? "GET" : "POST",
): Promise<{ ok: boolean; status: number; data: T & { success?: boolean; message?: string } }> {
  const res = await apiFetch(path, {
    method,
    headers: { Authorization: `Bearer ${authToken()}`, "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let data: unknown = {};
  try {
    data = await res.json();
  } catch {
    data = {};
  }
  return { ok: res.ok, status: res.status, data: data as T & { success?: boolean; message?: string } };
}

/** True when the backend answered with JSON (not an HTML 404/error page from a host with no backend). */
export function isJsonResponse(res: Response): boolean {
  return (res.headers.get("content-type") ?? "").includes("application/json");
}

/**
 * Server-sent events without the session token in the URL. EventSource cannot set headers, so the
 * page first asks the backend for a one-time 60-second ticket (POST /api/stream/ticket) and opens the
 * stream with that. Listeners registered before the ticket arrives are attached when it does.
 */
export class LazyStream {
  private es: EventSource | null = null;
  private closed = false;
  private pending: Array<[string, (e: MessageEvent) => void]> = [];
  private _onerror: (() => void) | null = null;

  constructor() {
    const token = authToken();
    if (!token) return;
    apiFetch("/api/stream/ticket", { method: "POST", headers: { Authorization: `Bearer ${token}` } })
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(String(r.status)))))
      .then((d: { ticket: string }) => {
        if (this.closed) return;
        this.es = new EventSource(apiUrl(`/api/stream?ticket=${encodeURIComponent(d.ticket)}`));
        for (const [type, cb] of this.pending) this.es.addEventListener(type, cb as EventListener);
        this.pending = [];
        this.es.onerror = () => this._onerror?.();
      })
      .catch(() => this._onerror?.());
  }

  addEventListener(type: string, cb: (e: MessageEvent) => void): void {
    if (this.es) this.es.addEventListener(type, cb as EventListener);
    else this.pending.push([type, cb]);
  }

  set onerror(cb: (() => void) | null) {
    this._onerror = cb;
    if (this.es) this.es.onerror = () => cb?.();
  }

  close(): void {
    this.closed = true;
    this.es?.close();
    this.es = null;
  }
}

export function openStream(): LazyStream {
  return new LazyStream();
}

export interface AskField {
  label: string;
  value?: string;
  type?: "text" | "number";
  numeric?: boolean;   // numeric keypad on phones (authenticator codes)
}

/**
 * In-page dialog that replaces window.prompt: Chrome lets a user silence a page's prompts
 * ("prevent this page from creating additional dialogs"), after which they return null at once and
 * every action that asked for input silently stopped. Resolves to the field values, or null on cancel.
 */
export function ask(title: string, fields: AskField[], confirmLabel = "Confirm"): Promise<string[] | null> {
  if (typeof document === "undefined") return Promise.resolve(null);
  return new Promise((resolve) => {
    const back = document.createElement("div");
    back.className = "fixed inset-0 z-[100] flex items-center justify-center bg-black/40 p-4";
    const box = document.createElement("form");
    box.setAttribute("role", "dialog");
    box.setAttribute("aria-modal", "true");
    box.setAttribute("aria-labelledby", "ask-title");
    box.className = "w-full max-w-sm space-y-3 rounded-2xl border border-border bg-card p-5 text-foreground shadow-xl";
    const h = document.createElement("h2");
    h.id = "ask-title";
    h.className = "text-sm font-semibold whitespace-pre-line";
    h.textContent = title;
    box.appendChild(h);
    const inputs = fields.map((f, i) => {
      const label = document.createElement("label");
      label.className = "block text-[12px] text-muted-foreground";
      label.textContent = f.label;
      const input = document.createElement("input");
      input.id = `ask-field-${i}`;
      input.type = f.type ?? "text";
      input.value = f.value ?? "";
      if (f.numeric) {
        input.inputMode = "numeric";
        input.autocomplete = "one-time-code";
      }
      input.className = "mt-1 w-full rounded-lg border border-border bg-background px-3 py-2 text-sm text-foreground";
      label.appendChild(input);
      box.appendChild(label);
      return input;
    });
    const row = document.createElement("div");
    row.className = "flex justify-end gap-2 pt-1";
    const cancel = document.createElement("button");
    cancel.type = "button";
    cancel.textContent = "Cancel";
    cancel.className = "rounded-lg border border-border px-3 py-1.5 text-sm hover:bg-muted";
    const ok = document.createElement("button");
    // type=button + explicit handlers: something on the page cancels the browser's implicit form
    // submission on click, which left the dialog open with nothing sent.
    ok.type = "button";
    ok.textContent = confirmLabel;
    ok.className = "rounded-lg bg-brand px-3 py-1.5 text-sm font-medium text-white";
    row.append(cancel, ok);
    box.appendChild(row);
    back.appendChild(box);
    const before = document.activeElement as HTMLElement | null;
    const done = (v: string[] | null) => {
      document.removeEventListener("keydown", onKey, true);
      back.remove();
      before?.focus?.();
      resolve(v);
    };
    // Escape cancels; the dashboard's single-key shortcuts must not fire while typing here
    const submit = () => done(inputs.map((i) => i.value));
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") done(null);
      else if (e.key === "Enter" && e.target instanceof HTMLInputElement) {
        e.preventDefault();
        submit();
      }
      e.stopPropagation();
    };
    document.addEventListener("keydown", onKey, true);
    cancel.onclick = () => done(null);
    back.onclick = (e) => e.target === back && done(null);
    ok.onclick = submit;
    box.onsubmit = (e) => {
      e.preventDefault();
      submit();
    };
    document.body.appendChild(back);
    (inputs[0] ?? ok).focus();
  });
}

/** Step-up MFA for destructive actions: the backend requires a fresh authenticator code. */
export async function askTotp(action: string): Promise<string | null> {
  const v = await ask(action, [{ label: "6-digit authenticator code (or a backup code)", numeric: true }]);
  const code = (v?.[0] ?? "").trim();
  return code.length >= 6 ? code : null;
}

const DEMO_KEY = "sentihealth.demo";

export function isDemoMode(): boolean {
  return typeof window !== "undefined" && sessionStorage.getItem(DEMO_KEY) === "1";
}

export function enterDemoMode(): void {
  sessionStorage.removeItem("auth_token");
  sessionStorage.setItem("is_admin", "1");
  sessionStorage.setItem(DEMO_KEY, "1");
}

export function exitDemoMode(): void {
  sessionStorage.removeItem(DEMO_KEY);
}
