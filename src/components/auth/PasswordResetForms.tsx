"use client";

import type { TurnstileInstance } from "@marsidev/react-turnstile";
import { CheckCircle2, KeyRound, MailCheck } from "lucide-react";
import { type FormEvent, useEffect, useRef, useState } from "react";
import {
  authPostJson,
  extractAndScrubFragmentToken,
  resolveAuthErrorMessage,
} from "@/lib/auth-client";
import { TurnstileField } from "./TurnstileField";

export interface ForgotFormCopy {
  emailLabel: string;
  emailPlaceholder: string;
  submit: string;
  doneTitle: string;
  doneBody: string;
  backLogin: string;
  working: string;
  errors: Record<string, string>;
}

export function ForgotPasswordForm({
  locale,
  turnstileSiteKey,
  copy,
}: {
  locale: "en" | "th";
  turnstileSiteKey?: string;
  copy: ForgotFormCopy;
}) {
  const [email, setEmail] = useState("");
  const [turnstileToken, setTurnstileToken] = useState<string | undefined>(undefined);
  const turnstileRef = useRef<TurnstileInstance | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await authPostJson("/api/auth/forgot-password", {
        email,
        locale,
        ...(turnstileToken ? { turnstileToken } : {}),
      });
      if (!res.ok) {
        setErrorMsg(resolveAuthErrorMessage(copy.errors, res.data.code));
        setTurnstileToken(undefined);
        turnstileRef.current?.reset();
        return;
      }
      setDone(true);
    } catch {
      setErrorMsg(resolveAuthErrorMessage(copy.errors));
    } finally {
      setBusy(false);
    }
  }

  if (done) {
    return (
      <div className="space-y-4 rounded-[4px] border border-[var(--status-verified)] bg-[var(--paper-2)] p-4">
        <div className="flex items-center gap-2 font-semibold text-[var(--status-verified)]">
          <MailCheck className="h-5 w-5 shrink-0" aria-hidden="true" />
          <h2>{copy.doneTitle}</h2>
        </div>
        <p className="text-sm text-[var(--ink)]">{copy.doneBody}</p>
        <a
          href={`/${locale}/auth/login`}
          className="inline-block text-sm font-medium text-[var(--accent-ink)] hover:underline"
        >
          {copy.backLogin}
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

      <form onSubmit={onSubmit} className="space-y-4">
        <div>
          <label htmlFor="forgot-email" className="block text-sm font-medium">
            {copy.emailLabel}
          </label>
          <input
            id="forgot-email"
            name="email"
            type="email"
            required
            autoComplete="email"
            placeholder={copy.emailPlaceholder}
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="mt-1 w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
          />
        </div>

        <TurnstileField
          siteKey={turnstileSiteKey}
          action="forgot_password"
          locale={locale}
          turnstileRef={turnstileRef}
          onToken={setTurnstileToken}
        />

        <button
          type="submit"
          disabled={busy}
          className="btn-press inline-flex w-full items-center justify-center rounded-[4px] bg-[var(--accent-fill)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
        >
          {busy ? copy.working : copy.submit}
        </button>
      </form>

      <p className="text-center text-sm">
        <a
          href={`/${locale}/auth/login`}
          className="font-medium text-[var(--accent-ink)] hover:underline"
        >
          {copy.backLogin}
        </a>
      </p>
    </div>
  );
}

export interface ResetFormCopy {
  newPasswordLabel: string;
  passwordHint: string;
  submit: string;
  successTitle: string;
  successBody: string;
  missingToken: string;
  requestNewLink: string;
  goLogin: string;
  working: string;
  errors: Record<string, string>;
}

export function ResetPasswordForm({ locale, copy }: { locale: "en" | "th"; copy: ResetFormCopy }) {
  const [token, setToken] = useState("");
  const [mounted, setMounted] = useState(false);
  const [newPassword, setNewPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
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
          href={`/${locale}/auth/forgot-password`}
          className="inline-block text-sm font-medium text-[var(--accent-ink)] hover:underline"
        >
          {copy.requestNewLink}
        </a>
      </div>
    );
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await authPostJson("/api/auth/reset-password", { token, newPassword });
      if (!res.ok) {
        setErrorMsg(resolveAuthErrorMessage(copy.errors, res.data.code));
        return;
      }
      setDone(true);
    } catch {
      setErrorMsg(resolveAuthErrorMessage(copy.errors));
    } finally {
      setBusy(false);
    }
  }

  if (done) {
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

      <form onSubmit={onSubmit} className="space-y-4">
        <div>
          <label htmlFor="reset-password" className="block text-sm font-medium">
            {copy.newPasswordLabel}
          </label>
          <input
            id="reset-password"
            name="newPassword"
            type="password"
            required
            minLength={12}
            maxLength={512}
            autoComplete="new-password"
            aria-describedby="reset-password-hint"
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            className="mt-1 w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
          />
          <p id="reset-password-hint" className="mt-1 text-xs text-[var(--muted)]">
            {copy.passwordHint}
          </p>
        </div>

        <button
          type="submit"
          disabled={busy}
          className="btn-press inline-flex w-full items-center justify-center gap-2 rounded-[4px] bg-[var(--accent-fill)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
        >
          <KeyRound className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{busy ? copy.working : copy.submit}</span>
        </button>
      </form>
    </div>
  );
}
