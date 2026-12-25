"use client";

import type { PublicKeyCredentialCreationOptionsJSON } from "@simplewebauthn/browser";
import { useRouter } from "next/navigation";
import { type FormEvent, useEffect, useState } from "react";
import {
  authGetJson,
  authPostJson,
  authRequestJson,
  resolveAuthErrorMessage,
} from "@/lib/auth-client";
import type { PublicUserProfile } from "@/server/account/profile";
import type {
  ActiveSessionView,
  PersonalAuditItem,
  PublicPasskeyView,
} from "@/server/account/settings";
import { StepUpBox, type StepUpBoxCopy } from "./StepUpBox";

export interface SettingsPanelCopy {
  passwordHeading: string;
  passwordNotice: string;
  currentPasswordLabel: string;
  newPasswordLabel: string;
  confirmPasswordLabel: string;
  passwordMismatch: string;
  changePasswordButton: string;
  passwordChangedNotice: string;
  mfaHeading: string;
  totpStatusLabel: string;
  totpActive: string;
  totpInactive: string;
  requestDisableTotp: string;
  disableTotpQueued: string;
  disableTotpNeedsPasskey: string;
  setupTotpLink: string;
  backupCodesHeading: string;
  backupCodesHint: string;
  regenerateBackupCodes: string;
  backupOnceTitle: string;
  backupOnceBody: string;
  dismissCodes: string;
  passkeysHeading: string;
  passkeysEmpty: string;
  addPasskeyLabel: string;
  addPasskeyPlaceholder: string;
  addPasskeyButton: string;
  renameButton: string;
  saveNameButton: string;
  cancelButton: string;
  deleteButton: string;
  deleteNeedsAnotherFactor: string;
  backedUpBadge: string;
  deviceBoundBadge: string;
  lastUsedLabel: string;
  passkeyAddedNotice: string;
  passkeyDeletedNotice: string;
  passkeyRenamedNotice: string;
  sessionsHeading: string;
  sessionsEmpty: string;
  currentDeviceBadge: string;
  revokeSession: string;
  revokeOthers: string;
  revokeAll: string;
  revokeAllHint: string;
  sessionsUpdatedNotice: string;
  auditHeading: string;
  auditEmpty: string;
  colTime: string;
  colEvent: string;
  colTarget: string;
  colOutcome: string;
  colDevice: string;
  signedBadge: string;
  loadMore: string;
  loading: string;
  dangerHeading: string;
  dangerBody: string;
  confirmPhraseLabel: string;
  confirmPhraseHint: string;
  deletePasswordLabel: string;
  deleteAccountButton: string;
  deleting: string;
  errors: Record<string, string>;
  stepUp: StepUpBoxCopy;
}

export function SettingsPanel({
  locale,
  profile,
  initialPasskeys,
  initialSessions,
  initialAudit,
  initialAuditCursor,
  stepUpFresh,
  copy,
}: {
  locale: "en" | "th";
  profile: PublicUserProfile;
  initialPasskeys: PublicPasskeyView[];
  initialSessions: ActiveSessionView[];
  initialAudit: PersonalAuditItem[];
  initialAuditCursor: string | null;
  stepUpFresh: boolean;
  copy: SettingsPanelCopy;
}) {
  const router = useRouter();
  const [stepUpReady, setStepUpReady] = useState(stepUpFresh);

  // Password change state
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [pwBusy, setPwBusy] = useState(false);
  const [pwError, setPwError] = useState<string | null>(null);
  const [pwSuccess, setPwSuccess] = useState(false);

  // MFA & Passkeys state
  const [passkeys, setPasskeys] = useState<PublicPasskeyView[]>(initialPasskeys);
  const [newPasskeyName, setNewPasskeyName] = useState("");
  const [renamingId, setRenamingId] = useState<string | null>(null);
  const [renameDraft, setRenameDraft] = useState("");
  const [mfaBusy, setMfaBusy] = useState(false);
  const [mfaError, setMfaError] = useState<string | null>(null);
  const [mfaNotice, setMfaNotice] = useState<string | null>(null);
  const [backupCodes, setBackupCodes] = useState<string[] | null>(null);

  // Sessions state
  const [sessions, setSessions] = useState<ActiveSessionView[]>(initialSessions);
  useEffect(() => {
    setSessions(initialSessions);
  }, [initialSessions]);
  const [sessBusy, setSessBusy] = useState(false);
  const [sessError, setSessError] = useState<string | null>(null);
  const [sessNotice, setSessNotice] = useState<string | null>(null);

  // Personal audit state
  const [auditItems, setAuditItems] = useState<PersonalAuditItem[]>(initialAudit);
  const [auditCursor, setAuditCursor] = useState<string | null>(initialAuditCursor);
  const [auditLoading, setAuditLoading] = useState(false);

  // PDPA Account Deletion state
  const [deletePassword, setDeletePassword] = useState("");
  const [confirmPhrase, setConfirmPhrase] = useState("");
  const [delBusy, setDelBusy] = useState(false);
  const [delError, setDelError] = useState<string | null>(null);

  const errMsg = (code?: string) => resolveAuthErrorMessage(copy.errors, code);

  async function onChangePassword(e: FormEvent) {
    e.preventDefault();
    setPwError(null);
    setPwSuccess(false);
    if (newPassword !== confirmPassword) {
      setPwError(copy.passwordMismatch);
      return;
    }
    setPwBusy(true);
    try {
      const res = await authPostJson("/api/app/settings/password", {
        currentPassword,
        newPassword,
      });
      if (!res.ok) {
        if (res.data.code === "STEP_UP_REQUIRED") setStepUpReady(false);
        setPwError(errMsg(res.data.code));
        return;
      }
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setPwSuccess(true);
      // DG4-16: Refresh active sessions immediately because password change rotated the session family
      const sessRes = await authGetJson<{ sessions?: ActiveSessionView[] }>(
        "/api/app/settings/sessions",
      );
      if (sessRes.ok && sessRes.data.sessions) {
        setSessions(sessRes.data.sessions);
      }
      router.refresh();
    } catch {
      setPwError(errMsg("GENERIC"));
    } finally {
      setPwBusy(false);
    }
  }

  async function onRequestTotpDisable() {
    setMfaBusy(true);
    setMfaError(null);
    setMfaNotice(null);
    try {
      const res = await authRequestJson("POST", "/api/app/settings/totp/disable");
      if (!res.ok) {
        if (res.data.code === "STEP_UP_REQUIRED") setStepUpReady(false);
        setMfaError(errMsg(res.data.code));
        return;
      }
      setMfaNotice(copy.disableTotpQueued);
    } catch {
      setMfaError(errMsg("GENERIC"));
    } finally {
      setMfaBusy(false);
    }
  }

  async function onRegenerateBackupCodes() {
    setMfaBusy(true);
    setMfaError(null);
    setMfaNotice(null);
    try {
      const res = await authRequestJson<{ backupCodes?: string[] }>(
        "POST",
        "/api/app/settings/backup-codes",
      );
      if (!res.ok || !res.data.backupCodes) {
        if (res.data.code === "STEP_UP_REQUIRED") setStepUpReady(false);
        setMfaError(errMsg(res.data.code));
        return;
      }
      setBackupCodes(res.data.backupCodes);
    } catch {
      setMfaError(errMsg("GENERIC"));
    } finally {
      setMfaBusy(false);
    }
  }

  async function onAddPasskey(e: FormEvent) {
    e.preventDefault();
    setMfaBusy(true);
    setMfaError(null);
    setMfaNotice(null);
    try {
      const optRes = await authPostJson<{ options?: PublicKeyCredentialCreationOptionsJSON }>(
        "/api/auth/passkeys/register/options",
        {},
      );
      if (!optRes.ok || !optRes.data.options) {
        if (optRes.data.code === "STEP_UP_REQUIRED") setStepUpReady(false);
        setMfaError(errMsg(optRes.data.code));
        return;
      }
      const { startRegistration } = await import("@simplewebauthn/browser");
      const attestation = await startRegistration({ optionsJSON: optRes.data.options });
      const verifyRes = await authPostJson("/api/auth/passkeys/register/verify", {
        name: newPasskeyName.trim() || "Workstation Passkey",
        response: attestation as unknown as Record<string, unknown>,
      });
      if (!verifyRes.ok) {
        setMfaError(errMsg(verifyRes.data.code));
        return;
      }
      setNewPasskeyName("");
      setMfaNotice(copy.passkeyAddedNotice);
      const listRes = await authGetJson<{ passkeys?: PublicPasskeyView[] }>(
        "/api/app/settings/passkeys",
      );
      if (listRes.ok && listRes.data.passkeys) {
        setPasskeys(listRes.data.passkeys);
      }
      router.refresh();
    } catch {
      setMfaError(errMsg("PASSKEY_VERIFICATION_FAILED"));
    } finally {
      setMfaBusy(false);
    }
  }

  async function onRenamePasskey(id: string) {
    if (!renameDraft.trim()) return;
    setMfaBusy(true);
    setMfaError(null);
    setMfaNotice(null);
    try {
      const res = await authRequestJson<{ name?: string }>(
        "PATCH",
        `/api/app/settings/passkeys/${encodeURIComponent(id)}`,
        { name: renameDraft.trim() },
      );
      if (!res.ok || !res.data.name) {
        setMfaError(errMsg(res.data.code));
        return;
      }
      const renamed = res.data.name;
      setPasskeys((prev) =>
        prev.map((pk) => (pk.credentialIdHash === id ? { ...pk, name: renamed } : pk)),
      );
      setRenamingId(null);
      setRenameDraft("");
      setMfaNotice(copy.passkeyRenamedNotice);
    } catch {
      setMfaError(errMsg("GENERIC"));
    } finally {
      setMfaBusy(false);
    }
  }

  async function onDeletePasskey(id: string) {
    setMfaBusy(true);
    setMfaError(null);
    setMfaNotice(null);
    try {
      const res = await authRequestJson(
        "DELETE",
        `/api/app/settings/passkeys/${encodeURIComponent(id)}`,
      );
      if (!res.ok) {
        if (res.data.code === "STEP_UP_REQUIRED") setStepUpReady(false);
        setMfaError(errMsg(res.data.code));
        return;
      }
      setPasskeys((prev) => prev.filter((pk) => pk.credentialIdHash !== id));
      setMfaNotice(copy.passkeyDeletedNotice);
      router.refresh();
    } catch {
      setMfaError(errMsg("GENERIC"));
    } finally {
      setMfaBusy(false);
    }
  }

  async function onRevokeSingleSession(familyId: string) {
    setSessBusy(true);
    setSessError(null);
    setSessNotice(null);
    try {
      const res = await authRequestJson<{ signedOutCurrent?: boolean }>(
        "DELETE",
        `/api/app/settings/sessions/${encodeURIComponent(familyId)}`,
      );
      if (!res.ok) {
        setSessError(errMsg(res.data.code));
        return;
      }
      if (res.data.signedOutCurrent) {
        window.location.assign(`/${locale}/auth/login`);
        return;
      }
      setSessions((prev) => prev.filter((s) => s.familyId !== familyId));
      setSessNotice(copy.sessionsUpdatedNotice);
    } catch {
      setSessError(errMsg("GENERIC"));
    } finally {
      setSessBusy(false);
    }
  }

  async function onRevokeSessionsBatch(mode: "others" | "all") {
    setSessBusy(true);
    setSessError(null);
    setSessNotice(null);
    try {
      const res = await authRequestJson<{ signedOutCurrent?: boolean }>(
        "DELETE",
        "/api/app/settings/sessions",
        { mode },
      );
      if (!res.ok) {
        if (res.data.code === "STEP_UP_REQUIRED") setStepUpReady(false);
        setSessError(errMsg(res.data.code));
        return;
      }
      if (res.data.signedOutCurrent) {
        window.location.assign(`/${locale}/auth/login`);
        return;
      }
      setSessions((prev) => prev.filter((s) => s.isCurrent));
      setSessNotice(copy.sessionsUpdatedNotice);
    } catch {
      setSessError(errMsg("GENERIC"));
    } finally {
      setSessBusy(false);
    }
  }

  async function onLoadMoreAudit(): Promise<void> {
    if (!auditCursor) return;
    setAuditLoading(true);
    try {
      const res = await authGetJson<{
        items?: PersonalAuditItem[];
        nextCursor?: string | null;
      }>(`/api/app/settings/audit?limit=25&cursor=${encodeURIComponent(auditCursor)}`);
      if (!res.ok) return;
      const newItems = res.data.items;
      if (newItems) {
        setAuditItems((prev) => [...prev, ...newItems]);
      }
      setAuditCursor(res.data.nextCursor ?? null);
    } finally {
      setAuditLoading(false);
    }
  }

  async function onDeleteAccount(e: FormEvent) {
    e.preventDefault();
    setDelBusy(true);
    setDelError(null);
    try {
      const res = await authRequestJson("DELETE", "/api/app/settings/account", {
        currentPassword: deletePassword,
        confirmPhrase: confirmPhrase.trim(),
      });
      if (!res.ok) {
        if (res.data.code === "STEP_UP_REQUIRED") setStepUpReady(false);
        setDelError(errMsg(res.data.code));
        return;
      }
      window.location.assign(`/${locale}/auth/login`);
    } catch {
      setDelError(errMsg("GENERIC"));
    } finally {
      setDelBusy(false);
    }
  }

  const canRemovePasskey = (pkCount: number) => profile.hasTotp || pkCount > 1;

  return (
    <div className="space-y-6">
      <StepUpBox
        hasTotp={profile.hasTotp}
        hasPasskey={passkeys.length > 0}
        initialFresh={stepUpReady}
        onVerified={() => setStepUpReady(true)}
        copy={copy.stepUp}
      />

      {/* Password rotation */}
      <form
        onSubmit={onChangePassword}
        className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5 space-y-4"
      >
        <h2 className="font-display text-base font-bold text-[var(--ink)]">
          {copy.passwordHeading}
        </h2>
        <p className="text-xs text-[var(--muted)] leading-[1.65]">{copy.passwordNotice}</p>

        {pwError ? (
          <div
            role="alert"
            className="rounded-[4px] border border-[var(--sev-critical)] bg-[var(--paper-2)] px-3 py-2 text-xs text-[var(--sev-critical)]"
          >
            {pwError}
          </div>
        ) : null}

        {pwSuccess ? (
          <div
            role="status"
            className="rounded-[4px] border border-[var(--status-verified)] bg-[var(--paper-2)] px-3 py-2 text-xs font-medium text-[var(--status-verified)]"
          >
            {copy.passwordChangedNotice}
          </div>
        ) : null}

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          <label className="block space-y-1 text-xs font-medium">
            <span>{copy.currentPasswordLabel}</span>
            <input
              type="password"
              required
              maxLength={512}
              autoComplete="current-password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
            />
          </label>
          <label className="block space-y-1 text-xs font-medium">
            <span>{copy.newPasswordLabel}</span>
            <input
              type="password"
              required
              minLength={12}
              maxLength={512}
              autoComplete="new-password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
            />
          </label>
          <label className="block space-y-1 text-xs font-medium">
            <span>{copy.confirmPasswordLabel}</span>
            <input
              type="password"
              required
              minLength={12}
              maxLength={512}
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
            />
          </label>
        </div>

        <button
          type="submit"
          disabled={pwBusy}
          className="btn-press inline-flex items-center gap-2 rounded-[4px] bg-[var(--accent-fill)] px-4 py-2 text-xs font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
        >
          <span>{pwBusy ? copy.loading : copy.changePasswordButton}</span>
        </button>
      </form>

      {/* MFA Factors & Passkeys */}
      <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5 space-y-5">
        <h2 className="font-display text-base font-bold text-[var(--ink)]">{copy.mfaHeading}</h2>

        {mfaError ? (
          <div
            role="alert"
            className="rounded-[4px] border border-[var(--sev-critical)] bg-[var(--paper-2)] px-3 py-2 text-xs text-[var(--sev-critical)]"
          >
            {mfaError}
          </div>
        ) : null}

        {mfaNotice ? (
          <div
            role="status"
            className="rounded-[4px] border border-[var(--status-verified)] bg-[var(--paper-2)] px-3 py-2 text-xs font-medium text-[var(--status-verified)]"
          >
            {mfaNotice}
          </div>
        ) : null}

        {/* TOTP row */}
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-[4px] border border-[var(--line)] bg-[var(--paper-2)] p-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <span className="text-sm font-semibold text-[var(--ink)]">
                {copy.totpStatusLabel}
              </span>
              <span
                className={`rounded-[4px] border px-2 py-0.5 text-xs font-medium ${
                  profile.hasTotp
                    ? "border-[var(--status-verified)] text-[var(--status-verified)]"
                    : "border-[var(--line-strong)] text-[var(--muted)]"
                }`}
              >
                {profile.hasTotp ? copy.totpActive : copy.totpInactive}
              </span>
            </div>
            {profile.hasTotp && passkeys.length === 0 ? (
              <p className="text-xs text-[var(--muted)]">{copy.disableTotpNeedsPasskey}</p>
            ) : null}
          </div>

          {profile.hasTotp ? (
            <button
              type="button"
              disabled={mfaBusy || passkeys.length === 0}
              onClick={onRequestTotpDisable}
              className="btn-press rounded-[4px] border border-[var(--line-strong)] bg-[var(--surface)] px-3 py-1.5 text-xs font-medium text-[var(--ink)] hover:bg-[var(--paper)] disabled:opacity-50"
            >
              {copy.requestDisableTotp}
            </button>
          ) : (
            <a
              href={`/${locale}/auth/mfa-setup?next=${encodeURIComponent(`/${locale}/app/settings`)}`}
              className="btn-press inline-flex items-center gap-1.5 rounded-[4px] bg-[var(--accent-fill)] px-3 py-1.5 text-xs font-semibold text-[var(--accent-contrast)]"
            >
              <span>{copy.setupTotpLink}</span>
            </a>
          )}
        </div>

        {/* Backup codes regeneration */}
        <div className="rounded-[4px] border border-[var(--line)] bg-[var(--paper-2)] p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-[var(--ink)]">{copy.backupCodesHeading}</h3>
              <p className="text-xs text-[var(--muted)]">{copy.backupCodesHint}</p>
            </div>
            <button
              type="button"
              disabled={mfaBusy}
              onClick={onRegenerateBackupCodes}
              className="btn-press rounded-[4px] border border-[var(--line-strong)] bg-[var(--surface)] px-3 py-1.5 text-xs font-medium text-[var(--ink)] hover:bg-[var(--paper)] disabled:opacity-50"
            >
              {copy.regenerateBackupCodes}
            </button>
          </div>

          {backupCodes ? (
            <div className="rounded-[4px] border-2 border-[var(--accent)] bg-[var(--surface)] p-4 space-y-3">
              {/* DG3-F-M1: Keep raw backup codes outside aria-live */}
              <h4 role="status" className="text-xs font-bold text-[var(--accent-ink)]">
                {copy.backupOnceTitle}
              </h4>
              <p className="text-xs text-[var(--muted)]">{copy.backupOnceBody}</p>
              <ul className="font-mono-data grid grid-cols-2 gap-2 text-xs text-[var(--ink)] sm:grid-cols-5">
                {backupCodes.map((code) => (
                  <li
                    key={code}
                    className="rounded-[4px] border border-[var(--line)] bg-[var(--paper-2)] px-2 py-1 text-center"
                  >
                    {code}
                  </li>
                ))}
              </ul>
              <button
                type="button"
                onClick={() => setBackupCodes(null)}
                className="btn-press rounded-[4px] border border-[var(--line-strong)] bg-[var(--surface)] px-3 py-1.5 text-xs font-medium text-[var(--ink)]"
              >
                {copy.dismissCodes}
              </button>
            </div>
          ) : null}
        </div>

        {/* Passkeys list & add */}
        <div className="space-y-3">
          <h3 className="text-sm font-semibold text-[var(--ink)]">{copy.passkeysHeading}</h3>

          {passkeys.length === 0 ? (
            <p className="text-xs text-[var(--muted)]">{copy.passkeysEmpty}</p>
          ) : (
            <ul className="divide-y divide-[var(--line)] rounded-[4px] border border-[var(--line)] bg-[var(--paper-2)]">
              {passkeys.map((pk) => (
                <li
                  key={pk.credentialIdHash}
                  className="p-3.5 flex flex-wrap items-center justify-between gap-3"
                >
                  <div className="min-w-0 space-y-1">
                    {renamingId === pk.credentialIdHash ? (
                      <div className="flex flex-wrap items-center gap-2">
                        <input
                          type="text"
                          aria-label={copy.addPasskeyLabel}
                          maxLength={64}
                          value={renameDraft}
                          onChange={(e) => setRenameDraft(e.target.value)}
                          className="rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-2.5 py-1 text-xs text-[var(--ink)]"
                        />
                        <button
                          type="button"
                          disabled={mfaBusy}
                          onClick={() => onRenamePasskey(pk.credentialIdHash)}
                          className="rounded-[4px] bg-[var(--accent-fill)] px-2.5 py-1 text-xs font-semibold text-[var(--accent-contrast)]"
                        >
                          {copy.saveNameButton}
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setRenamingId(null);
                            setRenameDraft("");
                          }}
                          className="rounded-[4px] border border-[var(--line)] bg-[var(--surface)] px-2.5 py-1 text-xs"
                        >
                          {copy.cancelButton}
                        </button>
                      </div>
                    ) : (
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-medium text-[var(--ink)] [overflow-wrap:anywhere]">
                          {pk.name}
                        </span>
                        <span className="rounded-[4px] border border-[var(--line)] bg-[var(--surface)] px-2 py-0.5 text-[11px] text-[var(--muted)]">
                          {pk.backedUp ? copy.backedUpBadge : copy.deviceBoundBadge}
                        </span>
                      </div>
                    )}
                    <p className="font-mono-data text-xs text-[var(--muted)]">
                      {copy.lastUsedLabel}: {pk.lastUsedAt.slice(0, 16).replace("T", " ")} UTC
                    </p>
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={mfaBusy}
                      onClick={() => {
                        setRenamingId(pk.credentialIdHash);
                        setRenameDraft(pk.name);
                      }}
                      className="rounded-[4px] border border-[var(--line-strong)] bg-[var(--surface)] px-2.5 py-1 text-xs font-medium text-[var(--ink)]"
                    >
                      {copy.renameButton}
                    </button>
                    <button
                      type="button"
                      disabled={mfaBusy || !canRemovePasskey(passkeys.length)}
                      title={
                        !canRemovePasskey(passkeys.length)
                          ? copy.deleteNeedsAnotherFactor
                          : undefined
                      }
                      onClick={() => onDeletePasskey(pk.credentialIdHash)}
                      className="rounded-[4px] border border-[var(--sev-critical)] bg-[var(--surface)] px-2.5 py-1 text-xs font-medium text-[var(--sev-critical)] disabled:opacity-40"
                    >
                      {copy.deleteButton}
                    </button>
                  </div>
                </li>
              ))}
            </ul>
          )}

          <form onSubmit={onAddPasskey} className="flex flex-wrap items-end gap-3 pt-1">
            <label className="block space-y-1 text-xs font-medium flex-1 min-w-[200px]">
              <span>{copy.addPasskeyLabel}</span>
              <input
                type="text"
                maxLength={64}
                placeholder={copy.addPasskeyPlaceholder}
                value={newPasskeyName}
                onChange={(e) => setNewPasskeyName(e.target.value)}
                className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
              />
            </label>
            <button
              type="submit"
              disabled={mfaBusy}
              className="btn-press rounded-[4px] border border-[var(--line-strong)] bg-[var(--surface)] px-3.5 py-2 text-xs font-semibold text-[var(--ink)] hover:bg-[var(--paper-2)] disabled:opacity-50"
            >
              {copy.addPasskeyButton}
            </button>
          </form>
        </div>
      </section>

      {/* Active Sessions */}
      <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="font-display text-base font-bold text-[var(--ink)]">
            {copy.sessionsHeading}
          </h2>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={sessBusy || sessions.length <= 1}
              onClick={() => onRevokeSessionsBatch("others")}
              className="btn-press rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper-2)] px-3 py-1.5 text-xs font-medium text-[var(--ink)] disabled:opacity-50"
            >
              {copy.revokeOthers}
            </button>
            <button
              type="button"
              disabled={sessBusy}
              onClick={() => onRevokeSessionsBatch("all")}
              className="btn-press rounded-[4px] border border-[var(--sev-critical)] bg-[var(--surface)] px-3 py-1.5 text-xs font-medium text-[var(--sev-critical)] disabled:opacity-50"
            >
              {copy.revokeAll}
            </button>
          </div>
        </div>

        <p className="text-xs text-[var(--muted)]">{copy.revokeAllHint}</p>

        {sessError ? (
          <div
            role="alert"
            className="rounded-[4px] border border-[var(--sev-critical)] bg-[var(--paper-2)] px-3 py-2 text-xs text-[var(--sev-critical)]"
          >
            {sessError}
          </div>
        ) : null}

        {sessNotice ? (
          <div
            role="status"
            className="rounded-[4px] border border-[var(--status-verified)] bg-[var(--paper-2)] px-3 py-2 text-xs font-medium text-[var(--status-verified)]"
          >
            {sessNotice}
          </div>
        ) : null}

        {sessions.length === 0 ? (
          <p className="text-xs text-[var(--muted)]">{copy.sessionsEmpty}</p>
        ) : (
          <ul className="divide-y divide-[var(--line)] rounded-[4px] border border-[var(--line)] bg-[var(--paper-2)]">
            {sessions.map((s) => (
              <li
                key={s.familyId}
                className="p-3.5 flex flex-wrap items-center justify-between gap-3"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-medium text-[var(--ink)]">
                      {s.userAgentSummary}
                    </span>
                    <span className="font-mono-data rounded-[4px] border border-[var(--line)] bg-[var(--surface)] px-2 py-0.5 text-[11px] uppercase text-[var(--muted)]">
                      {s.mfaMethod}
                    </span>
                    {s.isCurrent ? (
                      <span className="rounded-[4px] border border-[var(--status-verified)] bg-[var(--surface)] px-2 py-0.5 text-[11px] font-semibold text-[var(--status-verified)]">
                        {copy.currentDeviceBadge}
                      </span>
                    ) : null}
                  </div>
                  <p className="font-mono-data text-xs text-[var(--muted)]">
                    {s.lastSeenAt.slice(0, 16).replace("T", " ")} UTC
                  </p>
                </div>
                <button
                  type="button"
                  disabled={sessBusy}
                  onClick={() => onRevokeSingleSession(s.familyId)}
                  className="rounded-[4px] border border-[var(--line-strong)] bg-[var(--surface)] px-3 py-1 text-xs font-medium text-[var(--ink)] hover:border-[var(--sev-critical)] hover:text-[var(--sev-critical)]"
                >
                  {copy.revokeSession}
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      {/* Personal Security Audit Log */}
      <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5 space-y-4">
        <h2 className="font-display text-base font-bold text-[var(--ink)]">{copy.auditHeading}</h2>

        {auditItems.length === 0 ? (
          <p className="text-xs text-[var(--muted)]">{copy.auditEmpty}</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-[var(--line-strong)] text-[var(--muted)]">
                  <th className="py-2 pr-3 font-medium">{copy.colTime}</th>
                  <th className="py-2 pr-3 font-medium">{copy.colEvent}</th>
                  <th className="py-2 pr-3 font-medium">{copy.colTarget}</th>
                  <th className="py-2 pr-3 font-medium">{copy.colOutcome}</th>
                  <th className="py-2 font-medium">{copy.colDevice}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--line)]">
                {auditItems.map((item) => (
                  <tr key={item.id}>
                    <td className="font-mono-data py-2 pr-3 whitespace-nowrap text-[var(--muted)]">
                      {item.createdAt.slice(0, 19).replace("T", " ")}
                    </td>
                    <td className="font-mono-data py-2 pr-3 text-[var(--ink)]">
                      <span>{item.eventType}</span>
                      {item.signed ? (
                        <span className="ml-1.5 rounded-[3px] border border-[var(--status-verified)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--status-verified)]">
                          {copy.signedBadge}
                        </span>
                      ) : null}
                    </td>
                    <td className="font-mono-data py-2 pr-3 text-[var(--muted)]">
                      {item.targetType}
                    </td>
                    <td className="py-2 pr-3">{item.outcome}</td>
                    <td className="py-2 text-[var(--muted)]">{item.userAgentSummary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {auditCursor ? (
          <button
            type="button"
            disabled={auditLoading}
            onClick={() => onLoadMoreAudit()}
            className="btn-press rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper-2)] px-3 py-1.5 text-xs font-medium text-[var(--ink)] disabled:opacity-50"
          >
            {auditLoading ? copy.loading : copy.loadMore}
          </button>
        ) : null}
      </section>

      {/* Danger Zone: PDPA Account Deletion */}
      <form
        onSubmit={onDeleteAccount}
        className="rounded-[6px] border-2 border-[var(--sev-critical)] bg-[var(--surface)] p-5 space-y-4"
      >
        <h2 className="font-display text-base font-bold text-[var(--sev-critical)]">
          {copy.dangerHeading}
        </h2>
        <p className="text-xs text-[var(--ink)] leading-[1.65]">{copy.dangerBody}</p>

        {delError ? (
          <div
            role="alert"
            className="rounded-[4px] border border-[var(--sev-critical)] bg-[var(--paper-2)] px-3 py-2 text-xs text-[var(--sev-critical)]"
          >
            {delError}
          </div>
        ) : null}

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <label className="block space-y-1 text-xs font-medium">
            <span>{copy.deletePasswordLabel}</span>
            <input
              type="password"
              required
              maxLength={512}
              autoComplete="current-password"
              value={deletePassword}
              onChange={(e) => setDeletePassword(e.target.value)}
              className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
            />
          </label>
          <label className="block space-y-1 text-xs font-medium">
            <span>{copy.confirmPhraseLabel}</span>
            <input
              type="text"
              required
              pattern="DELETE"
              placeholder="DELETE"
              value={confirmPhrase}
              onChange={(e) => setConfirmPhrase(e.target.value)}
              className="font-mono-data w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
            />
            <span className="block text-[11px] text-[var(--muted)]">{copy.confirmPhraseHint}</span>
          </label>
        </div>

        <button
          type="submit"
          disabled={delBusy || confirmPhrase.trim() !== "DELETE"}
          className="btn-press rounded-[4px] bg-[var(--accent-fill)] px-4 py-2 text-xs font-semibold text-[var(--accent-contrast)] disabled:opacity-50"
        >
          {delBusy ? copy.deleting : copy.deleteAccountButton}
        </button>
      </form>
    </div>
  );
}
