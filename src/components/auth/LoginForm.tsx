"use client";

import type { TurnstileInstance } from "@marsidev/react-turnstile";
import type { PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/browser";
import { KeyRound, Lock } from "lucide-react";
import { type FormEvent, useRef, useState } from "react";
import { authPostJson, isSafeClientPath, resolveAuthErrorMessage } from "@/lib/auth-client";
import { TurnstileField } from "./TurnstileField";

export interface LoginFormCopy {
  emailLabel: string;
  emailPlaceholder: string;
  passwordLabel: string;
  submit: string;
  passkeyButton: string;
  forgotLink: string;
  signupPrompt: string;
  signupLink: string;
  working: string;
  errors: Record<string, string>;
}

export function LoginForm({
  locale,
  nextPath,
  turnstileSiteKey,
  copy,
}: {
  locale: "en" | "th";
  nextPath?: string;
  turnstileSiteKey?: string;
  copy: LoginFormCopy;
}) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [turnstileToken, setTurnstileToken] = useState<string | undefined>(undefined);
  const turnstileRef = useRef<TurnstileInstance | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const mapError = (code?: string) => resolveAuthErrorMessage(copy.errors, code);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await authPostJson<{
        nextStep?: "mfa_setup" | "mfa_verify";
        challengeToken?: string;
        availableMethods?: { totp: boolean; passkey: boolean; backup: boolean };
        next?: string;
      }>("/api/auth/login", {
        email,
        password,
        locale,
        ...(turnstileToken ? { turnstileToken } : {}),
        ...(nextPath ? { next: nextPath } : {}),
      });

      if (!res.ok) {
        setErrorMsg(mapError(res.data.code));
        setTurnstileToken(undefined);
        turnstileRef.current?.reset();
        return;
      }

      if (res.data.nextStep === "mfa_setup") {
        const dest = res.data.next
          ? `/${locale}/auth/mfa-setup?next=${encodeURIComponent(res.data.next)}`
          : `/${locale}/auth/mfa-setup`;
        window.location.assign(dest);
        return;
      }

      if (res.data.nextStep === "mfa_verify" && res.data.challengeToken) {
        sessionStorage.setItem(
          "sd_mfa_challenge",
          JSON.stringify({
            challengeToken: res.data.challengeToken,
            availableMethods: res.data.availableMethods ?? {
              totp: true,
              passkey: false,
              backup: true,
            },
            next: res.data.next ?? `/${locale}/app`,
          }),
        );
        window.location.assign(`/${locale}/auth/mfa`);
        return;
      }

      setErrorMsg(mapError("GENERIC"));
    } catch {
      setErrorMsg(mapError("GENERIC"));
    } finally {
      setBusy(false);
    }
  }

  async function onPasskeySignIn() {
    setBusy(true);
    setErrorMsg(null);
    try {
      const optRes = await authPostJson<{ options?: PublicKeyCredentialRequestOptionsJSON }>(
        "/api/auth/passkeys/login/options",
        {},
      );
      if (!optRes.ok || !optRes.data.options) {
        setErrorMsg(mapError(optRes.data.code));
        return;
      }

      const { startAuthentication } = await import("@simplewebauthn/browser");
      const assertion = await startAuthentication({ optionsJSON: optRes.data.options });
      const verifyRes = await authPostJson("/api/auth/passkeys/login/verify", {
        response: assertion,
      });
      if (!verifyRes.ok) {
        setErrorMsg(mapError(verifyRes.data.code));
        return;
      }

      // Full document navigation across Auth -> App CSP boundary (ADR-01)
      window.location.assign(isSafeClientPath(nextPath) ? nextPath : `/${locale}/app`);
    } catch {
      setErrorMsg(mapError("PASSKEY_VERIFICATION_FAILED"));
    } finally {
      setBusy(false);
    }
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
          <label htmlFor="login-email" className="block text-sm font-medium text-[var(--ink)]">
            {copy.emailLabel}
          </label>
          <input
            id="login-email"
            name="email"
            type="email"
            required
            autoComplete="username webauthn"
            placeholder={copy.emailPlaceholder}
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="mt-1 w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
          />
        </div>

        <div>
          <div className="flex items-center justify-between gap-2">
            <label htmlFor="login-password" className="block text-sm font-medium text-[var(--ink)]">
              {copy.passwordLabel}
            </label>
            <a
              href={`/${locale}/auth/forgot-password`}
              className="text-xs font-medium text-[var(--accent-ink)] hover:underline"
            >
              {copy.forgotLink}
            </a>
          </div>
          <input
            id="login-password"
            name="password"
            type="password"
            required
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="mt-1 w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
          />
        </div>

        <TurnstileField
          siteKey={turnstileSiteKey}
          action="login"
          locale={locale}
          turnstileRef={turnstileRef}
          onToken={setTurnstileToken}
        />

        <button
          type="submit"
          disabled={busy}
          className="btn-press inline-flex w-full items-center justify-center gap-2 rounded-[4px] bg-[var(--accent-fill)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
        >
          <Lock className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{busy ? copy.working : copy.submit}</span>
        </button>
      </form>

      <div className="border-t border-[var(--line)] pt-4">
        <button
          type="button"
          disabled={busy}
          onClick={onPasskeySignIn}
          className="btn-press inline-flex w-full items-center justify-center gap-2 rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-4 py-2.5 text-sm font-medium text-[var(--ink)] hover:bg-[var(--paper-2)] disabled:opacity-60"
        >
          <KeyRound className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{copy.passkeyButton}</span>
        </button>
      </div>

      <p className="text-center text-sm text-[var(--muted)]">
        {copy.signupPrompt}{" "}
        <a
          href={`/${locale}/auth/signup`}
          className="font-medium text-[var(--accent-ink)] hover:underline"
        >
          {copy.signupLink}
        </a>
      </p>
    </div>
  );
}
