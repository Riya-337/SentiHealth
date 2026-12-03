import { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { Download, KeyRound, X } from "lucide-react";
import { apiFetch, authToken } from "@/lib/api";

/** What the server returns when it enrols an authenticator (api/auth_helpers.py: _enrol_mfa). */
export type Enrol = { otpauth_uri: string; qr_svg: string; backup_codes: string[]; totp_secret: string };

/** Shown ONCE after an admin approves an account or resets an authenticator: the QR the user scans, the manual key and
 *  the backup codes. The server keeps only hashes of the codes, so closing this loses them. */
export function EnrolDialog({ username, enrol, title, onClose }: { username: string; enrol: Enrol; title: string; onClose: () => void }) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const download = () => {
    const blob = new Blob([`SentiHealth backup codes for ${username} (each works once)\n\n${enrol.backup_codes.join("\n")}\n`], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `sentihealth-backup-codes-${username}.txt`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return createPortal(
    <div role="dialog" aria-modal="true" aria-label={title} className="fixed inset-0 z-[1000] flex items-center justify-center overflow-auto bg-black/50 p-4">
      <div className="flex max-h-[90vh] w-full max-w-lg flex-col overflow-auto rounded-xl border border-border bg-background p-5 text-foreground shadow-2xl">
        <div className="mb-2 flex items-start justify-between gap-3">
          <h3 className="flex items-center gap-2 text-sm font-semibold">
            <KeyRound className="h-4 w-4" /> {title}
          </h3>
          <button onClick={onClose} aria-label="Close" className="rounded-md p-1 text-muted-foreground hover:bg-muted">
            <X className="h-4 w-4" />
          </button>
        </div>
        <p className="text-[12.5px] text-muted-foreground">
          Show this to <strong className="text-foreground">{username}</strong> now, in person. It appears only once: the server keeps only hashes of the backup codes.
        </p>
        <div className="mt-3 inline-block self-start rounded-2xl bg-white p-3" dangerouslySetInnerHTML={{ __html: enrol.qr_svg }} />
        <details className="mt-2 text-[12px] text-muted-foreground">
          <summary className="cursor-pointer">Can't scan? Enter the key manually</summary>
          <code className="mt-1 block break-all rounded-lg bg-muted/40 p-2 font-mono-sec">{enrol.totp_secret}</code>
        </details>
        <h4 className="mt-4 text-xs font-semibold">Backup codes (each works once)</h4>
        <div className="mt-1 grid grid-cols-2 gap-1 rounded-xl border border-border bg-muted/30 p-3 font-mono-sec text-[13px]">
          {enrol.backup_codes.map((c) => (
            <span key={c}>{c}</span>
          ))}
        </div>
        <div className="mt-3 flex gap-2">
          <button type="button" onClick={download} className="inline-flex items-center gap-2 rounded-lg border border-border px-3 py-1.5 text-xs font-medium hover:bg-muted">
            <Download className="h-3.5 w-3.5" /> Download codes
          </button>
          <button type="button" onClick={onClose} className="rounded-lg bg-brand px-3 py-1.5 text-xs font-semibold text-white">
            I have saved them
          </button>
        </div>
      </div>
    </div>,
    document.body,
  );
}

interface Row {
  username: string;
  role: string;
  status: string;
}

/** Approved accounts with a "Reset authenticator" button (lost phone, or a QR that was never shown). */
export function ApprovedUsers() {
  const [users, setUsers] = useState<Row[]>([]);
  const [confirming, setConfirming] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [enrol, setEnrol] = useState<{ username: string; data: Enrol } | null>(null);

  const load = async () => {
    try {
      const res = await apiFetch("/api/admin/users", { headers: { Authorization: `Bearer ${authToken()}` } });
      if (!res.ok) return;
      const rows: Row[] = await res.json();
      setUsers(rows.filter((u) => u.status === "approved"));
    } catch {
      /* the list simply stays empty */
    }
  };
  useEffect(() => {
    // refreshed like the pending list, so an account approved a moment ago appears without reloading the page
    load();
    const id = setInterval(load, 8000);
    return () => clearInterval(id);
  }, []);

  const reset = async (username: string) => {
    setBusy(username);
    setError("");
    try {
      const res = await apiFetch(`/api/admin/users/${encodeURIComponent(username)}/mfa/reset`, {
        method: "POST",
        headers: { Authorization: `Bearer ${authToken()}` },
      });
      const body = await res.json().catch(() => ({}));
      if (res.ok && typeof body.qr_svg === "string") {
        setEnrol({ username, data: body as Enrol });
        setConfirming(null);
      } else setError(body.message ?? `Could not reset (HTTP ${res.status}).`);
    } catch {
      setError("Backend unreachable.");
    } finally {
      setBusy(null);
    }
  };

  return (
    <section className="card-soft p-6" data-testid="approved-users">
      <h2 className="mb-3 text-[11px] font-semibold uppercase tracking-[0.12em] text-muted-foreground">Accounts: reset an authenticator</h2>
      {error && <p className="mb-2 text-[12.5px] text-alert">{error}</p>}
      {users.length === 0 ? (
        <p className="text-sm text-muted-foreground">No approved accounts.</p>
      ) : (
        <ul className="space-y-2">
          {users.map((u) => (
            <li key={u.username} className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-border bg-muted/30 px-4 py-2.5">
              <div>
                <span className="text-sm font-semibold">{u.username}</span>
                <span className="ml-3 text-[11px] text-muted-foreground">{u.role}</span>
              </div>
              {confirming === u.username ? (
                <div className="flex items-center gap-2 text-xs">
                  <span className="text-muted-foreground">Old codes stop working. Continue?</span>
                  <button onClick={() => reset(u.username)} disabled={busy === u.username} className="rounded-lg bg-status-threat px-3 py-1 font-semibold text-white disabled:opacity-50">
                    Yes, reset
                  </button>
                  <button onClick={() => setConfirming(null)} className="rounded-lg border border-border px-3 py-1">
                    Cancel
                  </button>
                </div>
              ) : (
                <button onClick={() => setConfirming(u.username)} className="rounded-lg border border-border px-3 py-1 text-xs font-medium hover:bg-muted">
                  Reset authenticator
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
      {enrol && <EnrolDialog username={enrol.username} enrol={enrol.data} title="New authenticator" onClose={() => setEnrol(null)} />}
    </section>
  );
}
