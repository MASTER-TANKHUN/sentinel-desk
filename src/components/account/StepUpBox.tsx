"use client";

import type { PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/browser";
import { type FormEvent, useEffect, useState } from "react";
import { authPostJson, resolveAuthErrorMessage } from "@/lib/auth-client";

export interface StepUpBoxCopy {
  title: string;
  description: string;
  tabTotp: string;
  tabPasskey: string;
  totpLabel: string;
  verifyTotp: string;
  verifyPasskey: string;
  verifying: string;
  verifiedBadge: string;
  verifiedHint: string;
  noTotp: string;
  noPasskey: string;
  errors: Record<string, string>;
}

export function StepUpBox({
  hasTotp = true,
  hasPasskey = true,
  initialFresh = false,
  onVerified,
  copy,
}: {
  hasTotp?: boolean;
  hasPasskey?: boolean;
  initialFresh?: boolean;
  onVerified?: (stepUpAt: string) => void;
  copy: StepUpBoxCopy;
}) {
  const [tab, setTab] = useState<"totp" | "passkey">(hasTotp ? "totp" : "passkey");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [verifiedAt, setVerifiedAt] = useState<string | null>(initialFresh ? "active" : null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // DG4-13: Sync verified badge immediately when parent detects 403 STEP_UP_REQUIRED
  useEffect(() => {
    if (!initialFresh) {
      setVerifiedAt(null);
    }
  }, [initialFresh]);

  async function onVerifyTotp(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await authPostJson<{ stepUpAt?: string }>("/api/auth/step-up", {
        method: "totp",
        code: code.trim(),
      });
      if (!res.ok || !res.data.stepUpAt) {
        setErrorMsg(resolveAuthErrorMessage(copy.errors, res.data.code));
        return;
      }
      setCode("");
      setVerifiedAt(res.data.stepUpAt);
      onVerified?.(res.data.stepUpAt);
    } catch {
      setErrorMsg(copy.errors.GENERIC ?? "Request failed");
    } finally {
      setBusy(false);
    }
  }

  async function onVerifyPasskey() {
    setBusy(true);
    setErrorMsg(null);
    try {
      const optRes = await authPostJson<{ options?: PublicKeyCredentialRequestOptionsJSON }>(
        "/api/auth/step-up/passkey-options",
        {},
      );
      if (!optRes.ok || !optRes.data.options) {
        setErrorMsg(resolveAuthErrorMessage(copy.errors, optRes.data.code));
        return;
      }
      const { startAuthentication } = await import("@simplewebauthn/browser");
      const assertion = await startAuthentication({ optionsJSON: optRes.data.options });
      const verifyRes = await authPostJson<{ stepUpAt?: string }>("/api/auth/step-up", {
        method: "passkey",
        assertionResponse: assertion as unknown as Record<string, unknown>,
      });
      if (!verifyRes.ok || !verifyRes.data.stepUpAt) {
        setErrorMsg(resolveAuthErrorMessage(copy.errors, verifyRes.data.code));
        return;
      }
      setVerifiedAt(verifyRes.data.stepUpAt);
      onVerified?.(verifyRes.data.stepUpAt);
    } catch {
      setErrorMsg(copy.errors.PASSKEY_VERIFICATION_FAILED ?? copy.errors.GENERIC ?? "Failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-display text-sm font-bold text-[var(--ink)]">{copy.title}</h2>
        {verifiedAt ? (
          <span
            role="status"
            className="rounded-[4px] border border-[var(--status-verified)] bg-[var(--paper-2)] px-2 py-0.5 text-xs font-semibold text-[var(--status-verified)]"
          >
            {copy.verifiedBadge}
          </span>
        ) : null}
      </div>

      <p className="text-xs text-[var(--muted)] leading-[1.65]">
        {verifiedAt ? copy.verifiedHint : copy.description}
      </p>

      <div className="flex flex-wrap gap-2" role="tablist" aria-label={copy.title}>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "totp"}
          onClick={() => {
            setTab("totp");
            setErrorMsg(null);
          }}
          className={`rounded-[4px] border px-3 py-1.5 text-xs font-medium ${
            tab === "totp"
              ? "border-[var(--accent)] bg-[var(--paper-2)] text-[var(--ink)] font-semibold"
              : "border-[var(--line)] bg-[var(--surface)] text-[var(--muted)] hover:text-[var(--ink)]"
          }`}
        >
          {copy.tabTotp}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "passkey"}
          onClick={() => {
            setTab("passkey");
            setErrorMsg(null);
          }}
          className={`rounded-[4px] border px-3 py-1.5 text-xs font-medium ${
            tab === "passkey"
              ? "border-[var(--accent)] bg-[var(--paper-2)] text-[var(--ink)] font-semibold"
              : "border-[var(--line)] bg-[var(--surface)] text-[var(--muted)] hover:text-[var(--ink)]"
          }`}
        >
          {copy.tabPasskey}
        </button>
      </div>

      {errorMsg ? (
        <div
          role="alert"
          className="rounded-[4px] border border-[var(--sev-critical)] bg-[var(--paper-2)] px-3 py-2 text-xs text-[var(--sev-critical)]"
        >
          {errorMsg}
        </div>
      ) : null}

      {tab === "totp" ? (
        hasTotp ? (
          <form onSubmit={onVerifyTotp} className="flex flex-wrap items-end gap-3">
            <label className="block space-y-1 text-xs font-medium min-w-[180px] flex-1">
              <span>{copy.totpLabel}</span>
              <input
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                required
                minLength={6}
                maxLength={12}
                placeholder="123456"
                value={code}
                onChange={(e) => setCode(e.target.value)}
                className="font-mono-data w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
              />
            </label>
            <button
              type="submit"
              disabled={busy}
              className="btn-press rounded-[4px] bg-[var(--accent-fill)] px-3.5 py-2 text-xs font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
            >
              {busy ? copy.verifying : copy.verifyTotp}
            </button>
          </form>
        ) : (
          <p className="text-xs text-[var(--muted)]">{copy.noTotp}</p>
        )
      ) : hasPasskey ? (
        <button
          type="button"
          disabled={busy}
          onClick={onVerifyPasskey}
          className="btn-press rounded-[4px] bg-[var(--accent-fill)] px-3.5 py-2 text-xs font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
        >
          {busy ? copy.verifying : copy.verifyPasskey}
        </button>
      ) : (
        <p className="text-xs text-[var(--muted)]">{copy.noPasskey}</p>
      )}
    </section>
  );
}
