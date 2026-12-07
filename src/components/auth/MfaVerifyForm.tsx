"use client";

import type { PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/browser";
import { startAuthentication } from "@simplewebauthn/browser";
import { KeyRound, ShieldCheck } from "lucide-react";
import { type FormEvent, useEffect, useState } from "react";
import { authPostJson, isSafeClientPath, resolveAuthErrorMessage } from "@/lib/auth-client";

export interface MfaVerifyCopy {
  tabTotp: string;
  tabBackup: string;
  tabPasskey: string;
  totpLabel: string;
  backupLabel: string;
  backupPlaceholder: string;
  submit: string;
  passkeySubmit: string;
  missingChallenge: string;
  backLogin: string;
  working: string;
  errors: Record<string, string>;
}

interface StoredMfaChallenge {
  challengeToken: string;
  availableMethods: { totp: boolean; passkey: boolean; backup: boolean };
  next: string;
}

export function MfaVerifyForm({ locale, copy }: { locale: "en" | "th"; copy: MfaVerifyCopy }) {
  const [challenge, setChallenge] = useState<StoredMfaChallenge | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [method, setMethod] = useState<"totp" | "backup" | "passkey">("totp");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    try {
      const raw = sessionStorage.getItem("sd_mfa_challenge");
      if (raw) {
        const parsed = JSON.parse(raw) as StoredMfaChallenge;
        if (parsed.challengeToken) {
          setChallenge(parsed);
          if (!parsed.availableMethods?.totp && parsed.availableMethods?.passkey) {
            setMethod("passkey");
          }
        }
      }
    } catch {
      // Ignore storage parse failure
    } finally {
      setLoaded(true);
    }
  }, []);

  const mapError = (c?: string) => resolveAuthErrorMessage(copy.errors, c);

  async function onVerifyCode(e: FormEvent) {
    e.preventDefault();
    if (!challenge || method === "passkey") return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await authPostJson("/api/auth/mfa/verify", {
        challengeToken: challenge.challengeToken,
        method,
        code: code.trim(),
      });
      if (!res.ok) {
        setErrorMsg(mapError(res.data.code));
        return;
      }
      sessionStorage.removeItem("sd_mfa_challenge");
      window.location.assign(isSafeClientPath(challenge.next) ? challenge.next : `/${locale}/app`);
    } catch {
      setErrorMsg(mapError("GENERIC"));
    } finally {
      setBusy(false);
    }
  }

  async function onVerifyPasskey() {
    if (!challenge) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const optRes = await authPostJson<{ options?: PublicKeyCredentialRequestOptionsJSON }>(
        "/api/auth/passkeys/login/options",
        { mfaChallengeToken: challenge.challengeToken },
      );
      if (!optRes.ok || !optRes.data.options) {
        setErrorMsg(mapError(optRes.data.code));
        return;
      }
      const assertion = await startAuthentication({ optionsJSON: optRes.data.options });
      const verifyRes = await authPostJson("/api/auth/passkeys/login/verify", {
        response: assertion,
      });
      if (!verifyRes.ok) {
        setErrorMsg(mapError(verifyRes.data.code));
        return;
      }
      sessionStorage.removeItem("sd_mfa_challenge");
      window.location.assign(isSafeClientPath(challenge.next) ? challenge.next : `/${locale}/app`);
    } catch {
      setErrorMsg(mapError("PASSKEY_VERIFICATION_FAILED"));
    } finally {
      setBusy(false);
    }
  }

  if (loaded && !challenge) {
    return (
      <div className="space-y-4">
        <p className="text-sm text-[var(--muted)]">{copy.missingChallenge}</p>
        <a
          href={`/${locale}/auth/login`}
          className="btn-press inline-flex w-full items-center justify-center rounded-[4px] bg-[var(--accent-fill)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-contrast)]"
        >
          {copy.backLogin}
        </a>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div role="tablist" className="grid grid-cols-3 gap-1 rounded-[4px] bg-[var(--paper-2)] p-1">
        {(["totp", "backup", "passkey"] as const).map((m) => (
          <button
            key={m}
            type="button"
            role="tab"
            aria-selected={method === m}
            onClick={() => {
              setMethod(m);
              setCode("");
              setErrorMsg(null);
            }}
            className={`rounded-[4px] px-2 py-2 text-xs font-semibold ${
              method === m
                ? "bg-[var(--surface)] text-[var(--ink)] border border-[var(--line-strong)]"
                : "text-[var(--muted)]"
            }`}
          >
            {m === "totp" ? copy.tabTotp : m === "backup" ? copy.tabBackup : copy.tabPasskey}
          </button>
        ))}
      </div>

      {errorMsg ? (
        <div
          role="alert"
          className="rounded-[4px] border border-[var(--sev-critical)] bg-[var(--paper-2)] px-3 py-2 text-sm text-[var(--sev-critical)]"
        >
          {errorMsg}
        </div>
      ) : null}

      {method === "passkey" ? (
        <button
          type="button"
          disabled={busy || !challenge}
          onClick={onVerifyPasskey}
          className="btn-press inline-flex w-full items-center justify-center gap-2 rounded-[4px] bg-[var(--accent-fill)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
        >
          <KeyRound className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{busy ? copy.working : copy.passkeySubmit}</span>
        </button>
      ) : (
        <form onSubmit={onVerifyCode} className="space-y-4">
          <div>
            <label htmlFor="mfa-code" className="block text-sm font-medium">
              {method === "totp" ? copy.totpLabel : copy.backupLabel}
            </label>
            <input
              id="mfa-code"
              name="code"
              type="text"
              required
              autoComplete="one-time-code"
              inputMode={method === "totp" ? "numeric" : "text"}
              placeholder={method === "totp" ? "123456" : copy.backupPlaceholder}
              value={code}
              onChange={(e) => setCode(e.target.value)}
              className="font-mono-data mt-1 w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
            />
          </div>
          <button
            type="submit"
            disabled={busy || !challenge}
            className="btn-press inline-flex w-full items-center justify-center gap-2 rounded-[4px] bg-[var(--accent-fill)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
          >
            <ShieldCheck className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{busy ? copy.working : copy.submit}</span>
          </button>
        </form>
      )}
    </div>
  );
}
