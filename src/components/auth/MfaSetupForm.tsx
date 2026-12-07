"use client";

import type { PublicKeyCredentialCreationOptionsJSON } from "@simplewebauthn/browser";
import { startRegistration } from "@simplewebauthn/browser";
import { CheckCircle2, KeyRound, QrCode, ShieldAlert } from "lucide-react";
import { type FormEvent, useState } from "react";
import { authPostJson, isSafeClientPath, resolveAuthErrorMessage } from "@/lib/auth-client";

export interface MfaSetupCopy {
  tabTotp: string;
  tabPasskey: string;
  startTotp: string;
  scanPrompt: string;
  qrAlt: string;
  manualKeyLabel: string;
  confirmCodeLabel: string;
  confirmTotp: string;
  passkeyNameLabel: string;
  passkeyNamePlaceholder: string;
  defaultPasskeyName: string;
  registerPasskey: string;
  backupReadyTitle: string;
  backupReadyBody: string;
  enterWorkspace: string;
  working: string;
  errors: Record<string, string>;
}

export function MfaSetupForm({
  locale,
  nextPath,
  copy,
}: {
  locale: "en" | "th";
  nextPath?: string;
  copy: MfaSetupCopy;
}) {
  const [tab, setTab] = useState<"totp" | "passkey">("totp");
  const [setupToken, setSetupToken] = useState<string | null>(null);
  const [qrSvg, setQrSvg] = useState<string | null>(null);
  const [secretBase32, setSecretBase32] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [passkeyName, setPasskeyName] = useState(copy.defaultPasskeyName);
  const [backupCodes, setBackupCodes] = useState<string[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const mapError = (c?: string) => resolveAuthErrorMessage(copy.errors, c);

  async function onStartTotp() {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await authPostJson<{
        setupToken?: string;
        qrSvg?: string;
        secretBase32?: string;
      }>("/api/auth/mfa/totp/setup", {});
      if (!res.ok || !res.data.setupToken || !res.data.qrSvg) {
        setErrorMsg(mapError(res.data.code));
        return;
      }
      setSetupToken(res.data.setupToken);
      setQrSvg(res.data.qrSvg);
      setSecretBase32(res.data.secretBase32 ?? null);
    } catch {
      setErrorMsg(mapError("GENERIC"));
    } finally {
      setBusy(false);
    }
  }

  async function onConfirmTotp(e: FormEvent) {
    e.preventDefault();
    if (!setupToken) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await authPostJson<{ backupCodes?: string[] }>("/api/auth/mfa/totp/confirm", {
        setupToken,
        code: code.trim(),
      });
      if (!res.ok || !res.data.backupCodes) {
        setErrorMsg(mapError(res.data.code));
        return;
      }
      setBackupCodes(res.data.backupCodes);
    } catch {
      setErrorMsg(mapError("GENERIC"));
    } finally {
      setBusy(false);
    }
  }

  async function onRegisterPasskey(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErrorMsg(null);
    try {
      const optRes = await authPostJson<{ options?: PublicKeyCredentialCreationOptionsJSON }>(
        "/api/auth/passkeys/register/options",
        {},
      );
      if (!optRes.ok || !optRes.data.options) {
        setErrorMsg(mapError(optRes.data.code));
        return;
      }
      const attestation = await startRegistration({ optionsJSON: optRes.data.options });
      const verifyRes = await authPostJson<{ backupCodes?: string[] | null }>(
        "/api/auth/passkeys/register/verify",
        { name: passkeyName.trim() || copy.defaultPasskeyName, response: attestation },
      );
      if (!verifyRes.ok) {
        setErrorMsg(mapError(verifyRes.data.code));
        return;
      }
      if (verifyRes.data.backupCodes && verifyRes.data.backupCodes.length > 0) {
        setBackupCodes(verifyRes.data.backupCodes);
      } else {
        window.location.assign(isSafeClientPath(nextPath) ? nextPath : `/${locale}/app`);
      }
    } catch {
      setErrorMsg(mapError("PASSKEY_VERIFICATION_FAILED"));
    } finally {
      setBusy(false);
    }
  }

  if (backupCodes) {
    const dest = isSafeClientPath(nextPath) ? nextPath : `/${locale}/app`;
    return (
      <div className="space-y-4">
        <div className="rounded-[4px] border border-[var(--status-verified)] bg-[var(--paper-2)] p-4">
          <div className="flex items-center gap-2 font-semibold text-[var(--status-verified)]">
            <CheckCircle2 className="h-5 w-5 shrink-0" aria-hidden="true" />
            <h2>{copy.backupReadyTitle}</h2>
          </div>
          <p className="mt-1 text-sm text-[var(--ink)]">{copy.backupReadyBody}</p>
          <ul className="mt-3 grid grid-cols-1 gap-1.5 sm:grid-cols-2">
            {backupCodes.map((c) => (
              <li
                key={c}
                className="font-mono-data rounded-[4px] border border-[var(--line)] bg-[var(--surface)] px-2.5 py-1.5 text-xs text-[var(--ink)] break-all"
              >
                {c}
              </li>
            ))}
          </ul>
        </div>
        <a
          href={dest}
          className="btn-press inline-flex w-full items-center justify-center rounded-[4px] bg-[var(--accent-fill)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-contrast)]"
        >
          {copy.enterWorkspace}
        </a>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div role="tablist" className="grid grid-cols-2 gap-2 rounded-[4px] bg-[var(--paper-2)] p-1">
        <button
          type="button"
          role="tab"
          aria-selected={tab === "totp"}
          onClick={() => {
            setTab("totp");
            setErrorMsg(null);
          }}
          className={`inline-flex items-center justify-center gap-1.5 rounded-[4px] px-3 py-2 text-xs font-semibold ${
            tab === "totp"
              ? "bg-[var(--surface)] text-[var(--ink)] border border-[var(--line-strong)]"
              : "text-[var(--muted)]"
          }`}
        >
          <QrCode className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>{copy.tabTotp}</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "passkey"}
          onClick={() => {
            setTab("passkey");
            setErrorMsg(null);
          }}
          className={`inline-flex items-center justify-center gap-1.5 rounded-[4px] px-3 py-2 text-xs font-semibold ${
            tab === "passkey"
              ? "bg-[var(--surface)] text-[var(--ink)] border border-[var(--line-strong)]"
              : "text-[var(--muted)]"
          }`}
        >
          <KeyRound className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>{copy.tabPasskey}</span>
        </button>
      </div>

      {errorMsg ? (
        <div
          role="alert"
          className="flex items-start gap-2 rounded-[4px] border border-[var(--sev-critical)] bg-[var(--paper-2)] px-3 py-2 text-sm text-[var(--sev-critical)]"
        >
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{errorMsg}</span>
        </div>
      ) : null}

      {tab === "totp" ? (
        !qrSvg ? (
          <button
            type="button"
            disabled={busy}
            onClick={onStartTotp}
            className="btn-press inline-flex w-full items-center justify-center gap-2 rounded-[4px] bg-[var(--accent-fill)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
          >
            <QrCode className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{busy ? copy.working : copy.startTotp}</span>
          </button>
        ) : (
          <form onSubmit={onConfirmTotp} className="space-y-4">
            <p className="text-sm text-[var(--muted)]">{copy.scanPrompt}</p>
            <div className="flex justify-center rounded-[4px] border border-[var(--line)] bg-white p-3">
              {/* eslint-disable @next/next/no-img-element */}
              {/* biome-ignore lint/performance/noImgElement: Dynamic data:image/svg+xml TOTP QR sandboxes SVG without dangerouslySetInnerHTML */}
              <img
                src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(qrSvg)}`}
                alt={copy.qrAlt}
                width={180}
                height={180}
              />
              {/* eslint-enable @next/next/no-img-element */}
            </div>
            {secretBase32 ? (
              <div className="rounded-[4px] border border-[var(--line)] bg-[var(--paper-2)] p-2.5">
                <span className="block text-xs text-[var(--muted)]">{copy.manualKeyLabel}</span>
                <code className="font-mono-data mt-0.5 block text-xs text-[var(--ink)] break-all">
                  {secretBase32}
                </code>
              </div>
            ) : null}

            <div>
              <label htmlFor="totp-confirm-code" className="block text-sm font-medium">
                {copy.confirmCodeLabel}
              </label>
              <input
                id="totp-confirm-code"
                name="code"
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                required
                pattern="\d{6}"
                maxLength={6}
                placeholder="123456"
                value={code}
                onChange={(e) => setCode(e.target.value)}
                className="font-mono-data mt-1 w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
              />
            </div>

            <button
              type="submit"
              disabled={busy}
              className="btn-press inline-flex w-full items-center justify-center rounded-[4px] bg-[var(--accent-fill)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
            >
              {busy ? copy.working : copy.confirmTotp}
            </button>
          </form>
        )
      ) : (
        <form onSubmit={onRegisterPasskey} className="space-y-4">
          <div>
            <label htmlFor="passkey-label" className="block text-sm font-medium">
              {copy.passkeyNameLabel}
            </label>
            <input
              id="passkey-label"
              name="passkeyName"
              type="text"
              required
              maxLength={64}
              placeholder={copy.passkeyNamePlaceholder}
              value={passkeyName}
              onChange={(e) => setPasskeyName(e.target.value)}
              className="mt-1 w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
            />
          </div>
          <button
            type="submit"
            disabled={busy}
            className="btn-press inline-flex w-full items-center justify-center gap-2 rounded-[4px] bg-[var(--accent-fill)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
          >
            <KeyRound className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{busy ? copy.working : copy.registerPasskey}</span>
          </button>
        </form>
      )}
    </div>
  );
}
