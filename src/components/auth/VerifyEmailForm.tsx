"use client";

import { CheckCircle2, MailCheck } from "lucide-react";
import { useEffect, useState } from "react";
import {
  authPostJson,
  extractAndScrubFragmentToken,
  resolveAuthErrorMessage,
} from "@/lib/auth-client";

export interface VerifyEmailCopy {
  submit: string;
  successTitle: string;
  successBody: string;
  missingToken: string;
  goLogin: string;
  working: string;
  errors: Record<string, string>;
}

export function VerifyEmailForm({ locale, copy }: { locale: "en" | "th"; copy: VerifyEmailCopy }) {
  const [token, setToken] = useState("");
  const [mounted, setMounted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [verified, setVerified] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    const extracted = extractAndScrubFragmentToken();
    setToken((prev) => extracted || prev);
    setMounted(true);
  }, []);

  if (!mounted) {
    return null;
  }

  if (!token) {
    return (
      <div className="space-y-4">
        <div
          role="alert"
          className="rounded-[4px] border border-[var(--sev-critical)] bg-[var(--paper-2)] px-3 py-2 text-sm text-[var(--sev-critical)]"
        >
          {copy.missingToken}
        </div>
        <a
          href={`/${locale}/auth/login`}
          className="inline-block text-sm font-medium text-[var(--accent-ink)] hover:underline"
        >
          {copy.goLogin}
        </a>
      </div>
    );
  }

  async function onVerify() {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await authPostJson("/api/auth/verify-email", { token });
      if (!res.ok) {
        setErrorMsg(resolveAuthErrorMessage(copy.errors, res.data.code));
        return;
      }
      setVerified(true);
    } catch {
      setErrorMsg(copy.errors.GENERIC ?? "Request failed");
    } finally {
      setBusy(false);
    }
  }

  if (verified) {
    return (
      <div className="space-y-4 rounded-[4px] border border-[var(--status-verified)] bg-[var(--paper-2)] p-4">
        <div className="flex items-center gap-2 font-semibold text-[var(--status-verified)]">
          <CheckCircle2 className="h-5 w-5 shrink-0" aria-hidden="true" />
          <h2>{copy.successTitle}</h2>
        </div>
        <p className="text-sm text-[var(--ink)]">{copy.successBody}</p>
        <a
          href={`/${locale}/auth/login`}
          className="btn-press inline-flex w-full items-center justify-center rounded-[4px] bg-[var(--accent-fill)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-contrast)]"
        >
          {copy.goLogin}
        </a>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {errorMsg ? (
        <div
          role="alert"
          className="rounded-[4px] border border-[var(--sev-critical)] bg-[var(--paper-2)] px-3 py-2 text-sm text-[var(--sev-critical)]"
        >
          {errorMsg}
        </div>
      ) : null}

      <button
        type="button"
        disabled={busy}
        onClick={onVerify}
        className="btn-press inline-flex w-full items-center justify-center gap-2 rounded-[4px] bg-[var(--accent-fill)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
      >
        <MailCheck className="h-4 w-4 shrink-0" aria-hidden="true" />
        <span>{busy ? copy.working : copy.submit}</span>
      </button>
    </div>
  );
}
