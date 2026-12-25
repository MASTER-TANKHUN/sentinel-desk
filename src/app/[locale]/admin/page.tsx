import { getTranslations } from "next-intl/server";
import { AdminUsersPanel } from "@/components/admin/AdminUsersPanel";
import { getAuthErrorMessages } from "@/lib/auth-messages";
import { getStepUpBoxCopy } from "@/lib/step-up-copy";
import { getUserProfile } from "@/server/account/profile";
import { listAdminUsers } from "@/server/admin/console";
import { resolveAdminPageSession } from "@/server/admin/guard";
import { STEP_UP_WINDOW_MS } from "@/server/auth/session";

export default async function AdminUsersPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale: rawLocale } = await params;
  const fallback = `/${rawLocale === "th" ? "th" : "en"}/admin`;
  const outcome = await resolveAdminPageSession(rawLocale, fallback);
  if (!outcome.allowed) {
    return null;
  }

  const { locale, session, reqMeta } = outcome;
  const [t, tSettings, usersPage, adminProfile, errors] = await Promise.all([
    getTranslations({ locale, namespace: "admin" }),
    getTranslations({ locale, namespace: "settings" }),
    listAdminUsers(session, { limit: 25 }, reqMeta),
    getUserProfile(session.uid),
    getAuthErrorMessages(locale),
  ]);
  const stepUpCopy = await getStepUpBoxCopy(locale, errors);
  const stepUpMs = Date.parse(session.stepUpAt);
  const stepUpFresh = Number.isFinite(stepUpMs) && Date.now() - stepUpMs <= STEP_UP_WINDOW_MS;

  return (
    <div className="space-y-6">
      <header className="border-b border-[var(--line)] pb-4">
        <h1 className="font-display text-2xl font-bold">{t("usersTitle")}</h1>
        <p className="mt-1 text-sm text-[var(--muted)] leading-[1.65]">{t("usersSubtitle")}</p>
      </header>

      <AdminUsersPanel
        currentAdminUid={session.uid}
        adminHasTotp={adminProfile?.hasTotp ?? true}
        adminHasPasskey={(adminProfile?.passkeyCount ?? 0) > 0}
        initialUsers={usersPage.items}
        initialCursor={usersPage.nextCursor}
        stepUpFresh={stepUpFresh}
        copy={{
          filterLabel: t("filterLabel"),
          filterAll: t("filterAll"),
          filterActive: t("filterActive"),
          filterSuspended: t("filterSuspended"),
          filterDeleting: t("filterDeleting"),
          filterAdmins: t("filterAdmins"),
          filterUsers: t("filterUsers"),
          colEmail: t("colEmail"),
          colName: t("colName"),
          colRole: t("colRole"),
          colStatus: t("colStatus"),
          colMfa: t("colMfa"),
          colActions: t("colActions"),
          mfaLockedBadge: t("mfaLockedBadge"),
          suspendButton: t("suspendButton"),
          unsuspendButton: t("unsuspendButton"),
          forceRevokeButton: t("forceRevokeButton"),
          promoteAdminButton: t("promoteAdminButton"),
          demoteUserButton: t("demoteUserButton"),
          selfBadge: t("selfBadge"),
          noUsers: t("noUsers"),
          loadMore: t("loadMore"),
          loading: tSettings("loading"),
          actionSuccess: t("actionSuccess"),
          stepUpRequiredHint: t("stepUpRequiredHint"),
          errors,
          stepUp: stepUpCopy,
        }}
      />
    </div>
  );
}
