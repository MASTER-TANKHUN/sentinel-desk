"use client";

import { type FormEvent, lazy, Suspense, useEffect, useState } from "react";
import type { StepUpBoxCopy } from "@/components/account/StepUpBox";
import {
  authPostJson,
  extractAndScrubFragmentToken,
  resolveAuthErrorMessage,
} from "@/lib/auth-client";

const LazyStepUpBox = lazy(() =>
  import("@/components/account/StepUpBox").then((m) => ({ default: m.StepUpBox })),
);

export interface VerifyEmailCopy {
  passwordLabel: string;
  passwordHint: string;
  resetInstead?: string;
  submit: string;
  successTitle: string;
  successBody: string;
  missingToken: string;
  goLogin: string;
  working: string;
  errors: Record<string, string>;
}

export function VerifyEmailForm({
  locale,
  copy,
  endpoint = "/api/auth/verify-email",
  passwordField = "password",
  inputId = "verify-password",
}: {
  locale: "en" | "th";
  copy: VerifyEmailCopy;
  endpoint?: string;
  passwordField?: "password" | "currentPassword";
  inputId?: string;
}) {
  const [token, setToken] = useState("");
  const [password, setPassword] = useState("");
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

  async function onVerify(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await authPostJson(endpoint, { token, [passwordField]: password });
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
        <div className="font-semibold text-[var(--status-verified)]">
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
    <form onSubmit={onVerify} className="space-y-4">
      {errorMsg ? (
        <div
          role="alert"
          className="rounded-[4px] border border-[var(--sev-critical)] bg-[var(--paper-2)] px-3 py-2 text-sm text-[var(--sev-critical)]"
        >
          {errorMsg}
        </div>
      ) : null}

      <div>
        <label htmlFor={inputId} className="block text-sm font-medium text-[var(--ink)]">
          {copy.passwordLabel}
        </label>
        <input
          id={inputId}
          name={passwordField}
          type="password"
          required
          maxLength={512}
          autoComplete="current-password"
          aria-describedby={`${inputId}-hint`}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          className="mt-1 w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
        />
        <p id={`${inputId}-hint`} className="mt-1 text-xs text-[var(--muted)]">
          {copy.passwordHint}
        </p>
      </div>

      <button
        type="submit"
        disabled={busy}
        className="btn-press inline-flex w-full items-center justify-center rounded-[4px] bg-[var(--accent-fill)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
      >
        {busy ? copy.working : copy.submit}
      </button>

      {copy.resetInstead ? (
        <a
          href={`/${locale}/auth/forgot-password`}
          className="inline-block text-sm font-medium text-[var(--accent-ink)] hover:underline"
        >
          {copy.resetInstead}
        </a>
      ) : null}
    </form>
  );
}

export interface ConfirmMfaDisableCopy {
  submit: string;
  successTitle: string;
  successBody: string;
  missingToken: string;
  needLogin: string;
  goLogin: string;
  goSettings: string;
  working: string;
  errors: Record<string, string>;
  stepUp: StepUpBoxCopy;
}

export function ConfirmMfaDisableForm({
  locale,
  hasTotp = true,
  hasPasskey = true,
  copy,
}: {
  locale: "en" | "th";
  hasTotp?: boolean;
  hasPasskey?: boolean;
  copy: ConfirmMfaDisableCopy;
}) {
  const [token, setToken] = useState("");
  const [mounted, setMounted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const [needsLogin, setNeedsLogin] = useState(false);
  const [needsStepUp, setNeedsStepUp] = useState(false);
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
          href={`/${locale}/app/settings`}
          className="inline-block text-sm font-medium text-[var(--accent-ink)] hover:underline"
        >
          {copy.goSettings}
        </a>
      </div>
    );
  }

  async function onConfirm() {
    setBusy(true);
    setErrorMsg(null);
    setNeedsLogin(false);
    try {
      const res = await authPostJson("/api/app/settings/totp/disable/confirm", { token });
      if (!res.ok) {
        if (res.status === 401) {
          setNeedsLogin(true);
          return;
        }
        if (res.data.code === "STEP_UP_REQUIRED") {
          setNeedsStepUp(true);
        }
        setErrorMsg(resolveAuthErrorMessage(copy.errors, res.data.code));
        return;
      }
      setDone(true);
    } catch {
      setErrorMsg(copy.errors.GENERIC ?? "Request failed");
    } finally {
      setBusy(false);
    }
  }

  if (done) {
    return (
      <div className="space-y-4 rounded-[4px] border border-[var(--status-verified)] bg-[var(--paper-2)] p-4">
        <div role="status" className="font-semibold text-[var(--status-verified)]">
          <h2>{copy.successTitle}</h2>
        </div>
        <p className="text-sm text-[var(--ink)]">{copy.successBody}</p>
        <a
          href={`/${locale}/app/settings`}
          className="btn-press inline-flex w-full items-center justify-center rounded-[4px] bg-[var(--accent-fill)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-contrast)]"
        >
          {copy.goSettings}
        </a>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {needsLogin ? (
        <div
          role="alert"
          className="space-y-2 rounded-[4px] border border-[var(--sev-critical)] bg-[var(--paper-2)] p-3 text-sm text-[var(--sev-critical)]"
        >
          <p>{copy.needLogin}</p>
          <a
            href={`/${locale}/auth/login`}
            className="inline-block font-semibold text-[var(--accent-ink)] underline"
          >
            {copy.goLogin}
          </a>
        </div>
      ) : null}

      {errorMsg ? (
        <div
          role="alert"
          className="rounded-[4px] border border-[var(--sev-critical)] bg-[var(--paper-2)] px-3 py-2 text-sm text-[var(--sev-critical)]"
        >
          {errorMsg}
        </div>
      ) : null}

      {needsStepUp ? (
        <Suspense fallback={null}>
          <LazyStepUpBox
            hasTotp={hasTotp}
            hasPasskey={hasPasskey}
            onVerified={() => {
              setNeedsStepUp(false);
              setErrorMsg(null);
            }}
            copy={copy.stepUp}
          />
        </Suspense>
      ) : null}

      <button
        type="button"
        disabled={busy}
        onClick={onConfirm}
        className="btn-press inline-flex w-full items-center justify-center rounded-[4px] bg-[var(--accent-fill)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
      >
        {busy ? copy.working : copy.submit}
      </button>
    </div>
  );
}
