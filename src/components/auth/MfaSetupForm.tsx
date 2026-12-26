"use client";

import type { PublicKeyCredentialCreationOptionsJSON } from "@simplewebauthn/browser";
import { type FormEvent, type KeyboardEvent, lazy, Suspense, useRef, useState } from "react";
import type { StepUpBoxCopy } from "@/components/account/StepUpBox";
import { authPostJson, isSafeClientPath, resolveAuthErrorMessage } from "@/lib/auth-client";

const LazyStepUpBox = lazy(() =>
  import("@/components/account/StepUpBox").then((m) => ({ default: m.StepUpBox })),
);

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
  stepUp?: StepUpBoxCopy;
}

export function MfaSetupForm({
  locale,
  nextPath,
  hasTotp = true,
  hasPasskey = true,
  copy,
}: {
  locale: "en" | "th";
  nextPath?: string;
  hasTotp?: boolean;
  hasPasskey?: boolean;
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
  const [needsStepUp, setNeedsStepUp] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const tabRefs = useRef<Partial<Record<"totp" | "passkey", HTMLButtonElement | null>>>({});

  const SETUP_TABS = ["totp", "passkey"] as const;

  function selectSetupTab(next: "totp" | "passkey", focusTab = false) {
    setTab(next);
    setErrorMsg(null);
    if (focusTab) {
      tabRefs.current[next]?.focus();
    }
  }

  function onTabKeyDown(e: KeyboardEvent<HTMLButtonElement>, currentIdx: number) {
    let targetIdx: number | null = null;
    if (e.key === "ArrowRight") {
      targetIdx = (currentIdx + 1) % SETUP_TABS.length;
    } else if (e.key === "ArrowLeft") {
      targetIdx = (currentIdx - 1 + SETUP_TABS.length) % SETUP_TABS.length;
    } else if (e.key === "Home") {
      targetIdx = 0;
    } else if (e.key === "End") {
      targetIdx = SETUP_TABS.length - 1;
    }
    if (targetIdx !== null) {
      e.preventDefault();
      const target = SETUP_TABS[targetIdx];
      if (target) {
        selectSetupTab(target, true);
      }
    }
  }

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
        if (res.data.code === "STEP_UP_REQUIRED") setNeedsStepUp(true);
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
      const res = await authPostJson<{ backupCodes?: string[] | null }>(
        "/api/auth/mfa/totp/confirm",
        {
          setupToken,
          code: code.trim(),
        },
      );
      if (!res.ok) {
        setErrorMsg(mapError(res.data.code));
        return;
      }
      if (res.data.backupCodes && res.data.backupCodes.length > 0) {
        setBackupCodes(res.data.backupCodes);
      } else {
        window.location.assign(isSafeClientPath(nextPath) ? nextPath : `/${locale}/app`);
      }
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
        if (optRes.data.code === "STEP_UP_REQUIRED") setNeedsStepUp(true);
        setErrorMsg(mapError(optRes.data.code));
        return;
      }
      const { startRegistration } = await import("@simplewebauthn/browser");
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
          <div className="font-semibold text-[var(--status-verified)]">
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
      <div
        role="tablist"
        aria-label="MFA enrollment methods"
        className="grid grid-cols-2 gap-2 rounded-[4px] bg-[var(--paper-2)] p-1"
      >
        <button
          ref={(el) => {
            tabRefs.current.totp = el;
          }}
          id="mfa-setup-tab-totp"
          type="button"
          role="tab"
          aria-selected={tab === "totp"}
          aria-controls="mfa-setup-panel-totp"
          tabIndex={tab === "totp" ? 0 : -1}
          onClick={() => selectSetupTab("totp")}
          onKeyDown={(e) => onTabKeyDown(e, 0)}
          className={`inline-flex items-center justify-center gap-1.5 rounded-[4px] px-3 py-2 text-xs font-semibold ${
            tab === "totp"
              ? "bg-[var(--surface)] text-[var(--ink)] border border-[var(--line-strong)]"
              : "text-[var(--muted)]"
          }`}
        >
          {copy.tabTotp}
        </button>
        <button
          ref={(el) => {
            tabRefs.current.passkey = el;
          }}
          id="mfa-setup-tab-passkey"
          type="button"
          role="tab"
          aria-selected={tab === "passkey"}
          aria-controls="mfa-setup-panel-passkey"
          tabIndex={tab === "passkey" ? 0 : -1}
          onClick={() => selectSetupTab("passkey")}
          onKeyDown={(e) => onTabKeyDown(e, 1)}
          className={`inline-flex items-center justify-center rounded-[4px] px-3 py-2 text-xs font-semibold ${
            tab === "passkey"
              ? "bg-[var(--surface)] text-[var(--ink)] border border-[var(--line-strong)]"
              : "text-[var(--muted)]"
          }`}
        >
          {copy.tabPasskey}
        </button>
      </div>

      {errorMsg ? (
        <div
          role="alert"
          className="rounded-[4px] border border-[var(--sev-critical)] bg-[var(--paper-2)] px-3 py-2 text-sm text-[var(--sev-critical)]"
        >
          {errorMsg}
        </div>
      ) : null}

      {needsStepUp && copy.stepUp ? (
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

      <div id={`mfa-setup-panel-${tab}`} role="tabpanel" aria-labelledby={`mfa-setup-tab-${tab}`}>
        {tab === "totp" ? (
          !qrSvg ? (
            <button
              type="button"
              disabled={busy}
              onClick={onStartTotp}
              className="btn-press inline-flex w-full items-center justify-center rounded-[4px] bg-[var(--accent-fill)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
            >
              {busy ? copy.working : copy.startTotp}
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
              className="btn-press inline-flex w-full items-center justify-center rounded-[4px] bg-[var(--accent-fill)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
            >
              {busy ? copy.working : copy.registerPasskey}
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
