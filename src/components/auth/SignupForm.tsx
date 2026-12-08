"use client";

import type { TurnstileInstance } from "@marsidev/react-turnstile";
import { MailCheck, UserPlus } from "lucide-react";
import { type FormEvent, useRef, useState } from "react";
import { authPostJson, resolveAuthErrorMessage } from "@/lib/auth-client";
import { TurnstileField } from "./TurnstileField";

export interface SignupFormCopy {
  displayNameLabel: string;
  displayNamePlaceholder: string;
  emailLabel: string;
  emailPlaceholder: string;
  passwordLabel: string;
  passwordHint: string;
  submit: string;
  loginPrompt: string;
  loginLink: string;
  checkEmailTitle: string;
  checkEmailBody: string;
  working: string;
  errors: Record<string, string>;
}

export function SignupForm({
  locale,
  turnstileSiteKey,
  copy,
}: {
  locale: "en" | "th";
  turnstileSiteKey?: string;
  copy: SignupFormCopy;
}) {
  const [displayName, setDisplayName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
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
      const res = await authPostJson("/api/auth/signup", {
        displayName,
        email,
        password,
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
          <h2>{copy.checkEmailTitle}</h2>
        </div>
        <p className="text-sm text-[var(--ink)]">{copy.checkEmailBody}</p>
        <a
          href={`/${locale}/auth/login`}
          className="inline-block text-sm font-medium text-[var(--accent-ink)] hover:underline"
        >
          {copy.loginLink}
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
          <label htmlFor="signup-name" className="block text-sm font-medium text-[var(--ink)]">
            {copy.displayNameLabel}
          </label>
          <input
            id="signup-name"
            name="displayName"
            type="text"
            required
            maxLength={80}
            autoComplete="name"
            placeholder={copy.displayNamePlaceholder}
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
            className="mt-1 w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
          />
        </div>

        <div>
          <label htmlFor="signup-email" className="block text-sm font-medium text-[var(--ink)]">
            {copy.emailLabel}
          </label>
          <input
            id="signup-email"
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

        <div>
          <label htmlFor="signup-password" className="block text-sm font-medium text-[var(--ink)]">
            {copy.passwordLabel}
          </label>
          <input
            id="signup-password"
            name="password"
            type="password"
            required
            minLength={12}
            maxLength={512}
            autoComplete="new-password"
            aria-describedby="signup-password-hint"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="mt-1 w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
          />
          <p id="signup-password-hint" className="mt-1 text-xs text-[var(--muted)]">
            {copy.passwordHint}
          </p>
        </div>

        <TurnstileField
          siteKey={turnstileSiteKey}
          action="signup"
          locale={locale}
          turnstileRef={turnstileRef}
          onToken={setTurnstileToken}
        />

        <button
          type="submit"
          disabled={busy}
          className="btn-press inline-flex w-full items-center justify-center gap-2 rounded-[4px] bg-[var(--accent-fill)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
        >
          <UserPlus className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{busy ? copy.working : copy.submit}</span>
        </button>
      </form>

      <p className="text-center text-sm text-[var(--muted)]">
        {copy.loginPrompt}{" "}
        <a
          href={`/${locale}/auth/login`}
          className="font-medium text-[var(--accent-ink)] hover:underline"
        >
          {copy.loginLink}
        </a>
      </p>
    </div>
  );
}
