import { notFound } from "next/navigation";
import { getTranslations } from "next-intl/server";
import { SettingsPanel } from "@/components/account/SettingsPanel";
import { WorkspaceRateLimited } from "@/components/domain/WorkspaceRateLimited";
import { getAuthErrorMessages } from "@/lib/auth-messages";
import { getStepUpBoxCopy } from "@/lib/step-up-copy";
import { getUserProfile } from "@/server/account/profile";
import {
  listActiveSessions,
  listPersonalAuditEvents,
  listUserPasskeys,
} from "@/server/account/settings";
import { isStepUpFresh } from "@/server/auth/session";
import { requireWorkspacePage } from "@/server/domain/page-session";

export default async function SettingsPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale: rawLocale } = await params;
  const normalizedLocale = rawLocale === "th" ? "th" : "en";
  const pagePath = `/${normalizedLocale}/app/settings`;
  const page = await requireWorkspacePage(rawLocale, pagePath);
  if (!page.ok) {
    return (
      <WorkspaceRateLimited
        locale={page.locale}
        retryAfterSeconds={page.retryAfterSeconds}
        retryHref={pagePath}
      />
    );
  }
  const { locale, session } = page;

  const [t, profile, passkeys, sessions, auditPage, errors] = await Promise.all([
    getTranslations({ locale, namespace: "settings" }),
    getUserProfile(session.uid),
    listUserPasskeys(session.uid),
    listActiveSessions(session),
    listPersonalAuditEvents(session, { limit: 25 }),
    getAuthErrorMessages(locale),
  ]);
  if (!profile) {
    notFound();
  }
  const stepUpCopy = await getStepUpBoxCopy(locale, errors);
  const stepUpFresh = isStepUpFresh(session);

  return (
    <div className="space-y-6">
      <header className="border-b border-[var(--line)] pb-4">
        <h1 className="font-display text-2xl font-bold">{t("title")}</h1>
        <p className="mt-1 text-sm text-[var(--muted)] leading-[1.65]">{t("subtitle")}</p>
      </header>

      <SettingsPanel
        locale={locale}
        profile={profile}
        initialPasskeys={passkeys}
        initialSessions={sessions}
        initialAudit={auditPage.items}
        initialAuditCursor={auditPage.nextCursor}
        stepUpFresh={stepUpFresh}
        copy={{
          passwordHeading: t("passwordHeading"),
          passwordNotice: t("passwordNotice"),
          currentPasswordLabel: t("currentPasswordLabel"),
          newPasswordLabel: t("newPasswordLabel"),
          confirmPasswordLabel: t("confirmPasswordLabel"),
          passwordMismatch: t("passwordMismatch"),
          changePasswordButton: t("changePasswordButton"),
          passwordChangedNotice: t("passwordChangedNotice"),
          mfaHeading: t("mfaHeading"),
          totpStatusLabel: t("totpStatusLabel"),
          totpActive: t("totpActive"),
          totpInactive: t("totpInactive"),
          requestDisableTotp: t("requestDisableTotp"),
          disableTotpQueued: t("disableTotpQueued"),
          disableTotpNeedsPasskey: t("disableTotpNeedsPasskey"),
          setupTotpLink: t("setupTotpLink"),
          backupCodesHeading: t("backupCodesHeading"),
          backupCodesHint: t("backupCodesHint"),
          regenerateBackupCodes: t("regenerateBackupCodes"),
          backupOnceTitle: t("backupOnceTitle"),
          backupOnceBody: t("backupOnceBody"),
          dismissCodes: t("dismissCodes"),
          passkeysHeading: t("passkeysHeading"),
          passkeysEmpty: t("passkeysEmpty"),
          addPasskeyLabel: t("addPasskeyLabel"),
          addPasskeyPlaceholder: t("addPasskeyPlaceholder"),
          addPasskeyButton: t("addPasskeyButton"),
          renameButton: t("renameButton"),
          saveNameButton: t("saveNameButton"),
          cancelButton: t("cancelButton"),
          deleteButton: t("deleteButton"),
          deleteNeedsAnotherFactor: t("deleteNeedsAnotherFactor"),
          backedUpBadge: t("backedUpBadge"),
          deviceBoundBadge: t("deviceBoundBadge"),
          lastUsedLabel: t("lastUsedLabel"),
          passkeyAddedNotice: t("passkeyAddedNotice"),
          passkeyDeletedNotice: t("passkeyDeletedNotice"),
          passkeyRenamedNotice: t("passkeyRenamedNotice"),
          sessionsHeading: t("sessionsHeading"),
          sessionsEmpty: t("sessionsEmpty"),
          currentDeviceBadge: t("currentDeviceBadge"),
          revokeSession: t("revokeSession"),
          revokeOthers: t("revokeOthers"),
          revokeAll: t("revokeAll"),
          revokeAllHint: t("revokeAllHint"),
          sessionsUpdatedNotice: t("sessionsUpdatedNotice"),
          auditHeading: t("auditHeading"),
          auditEmpty: t("auditEmpty"),
          colTime: t("colTime"),
          colEvent: t("colEvent"),
          colTarget: t("colTarget"),
          colOutcome: t("colOutcome"),
          colDevice: t("colDevice"),
          signedBadge: t("signedBadge"),
          loadMore: t("loadMore"),
          loading: t("loading"),
          dangerHeading: t("dangerHeading"),
          dangerBody: t("dangerBody"),
          confirmPhraseLabel: t("confirmPhraseLabel"),
          confirmPhraseHint: t("confirmPhraseHint"),
          deletePasswordLabel: t("deletePasswordLabel"),
          deleteAccountButton: t("deleteAccountButton"),
          deleting: t("deleting"),
          errors,
          stepUp: stepUpCopy,
        }}
      />
    </div>
  );
}
