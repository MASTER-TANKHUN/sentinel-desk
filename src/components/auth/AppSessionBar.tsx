"use client";

import { LogOut, RefreshCw } from "lucide-react";
import { useState } from "react";
import { authPostJson, coordinatedRefreshSession } from "@/lib/auth-client";

export function AppSessionBar({
  locale,
  copy,
}: {
  locale: "en" | "th";
  copy: {
    refreshSession: string;
    refreshOk: string;
    refreshFail: string;
    signOut: string;
  };
}) {
  const [status, setStatus] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function onRefresh() {
    setBusy(true);
    setStatus(null);
    const res = await coordinatedRefreshSession();
    setStatus(res.ok ? copy.refreshOk : copy.refreshFail);
    setBusy(false);
  }

  async function onLogout() {
    setBusy(true);
    try {
      await authPostJson("/api/auth/logout", {});
      window.location.assign(`/${locale}/auth/login`);
    } catch {
      setStatus(copy.refreshFail);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-wrap items-center gap-3">
      <button
        type="button"
        disabled={busy}
        onClick={onRefresh}
        className="btn-press inline-flex items-center gap-1.5 rounded-[4px] border border-[var(--line-strong)] bg-[var(--surface)] px-3 py-1.5 text-xs font-medium text-[var(--ink)] hover:bg-[var(--paper-2)] disabled:opacity-60"
      >
        <RefreshCw className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>{copy.refreshSession}</span>
      </button>

      <button
        type="button"
        disabled={busy}
        onClick={onLogout}
        className="btn-press inline-flex items-center gap-1.5 rounded-[4px] bg-[var(--accent-fill)] px-3 py-1.5 text-xs font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
      >
        <LogOut className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>{copy.signOut}</span>
      </button>

      {status ? (
        <span role="status" className="font-mono-data text-xs text-[var(--muted)]">
          {status}
        </span>
      ) : null}
    </div>
  );
}
