import { getTranslations } from "next-intl/server";
import { AdminAuditOpsPanel } from "@/components/admin/AdminAuditOpsPanel";
import { getAuthErrorMessages } from "@/lib/auth-messages";
import { getStepUpBoxCopy } from "@/lib/step-up-copy";
import { getUserProfile } from "@/server/account/profile";
import { getAdminOpsHealth, listAdminAuditLogs } from "@/server/admin/console";
import { resolveAdminPageSession } from "@/server/admin/guard";
import { STEP_UP_WINDOW_MS } from "@/server/auth/session";

export default async function AdminAuditPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale: rawLocale } = await params;
  const fallback = `/${rawLocale === "th" ? "th" : "en"}/admin/audit`;
  const outcome = await resolveAdminPageSession(rawLocale, fallback);
  if (!outcome.allowed) {
    return null;
  }

  const { locale, session, reqMeta } = outcome;
  const [tAdmin, tSettings, health, auditPage, adminProfile, errors] = await Promise.all([
    getTranslations({ locale, namespace: "admin" }),
    getTranslations({ locale, namespace: "settings" }),
    getAdminOpsHealth(session, reqMeta),
    listAdminAuditLogs(session, { limit: 30 }, reqMeta),
    getUserProfile(session.uid),
    getAuthErrorMessages(locale),
  ]);
  const stepUpCopy = await getStepUpBoxCopy(locale, errors);
  const stepUpMs = Date.parse(session.stepUpAt);
  const stepUpFresh = Number.isFinite(stepUpMs) && Date.now() - stepUpMs <= STEP_UP_WINDOW_MS;

  return (
    <div className="space-y-6">
      <header className="border-b border-[var(--line)] pb-4">
        <h1 className="font-display text-2xl font-bold">{tAdmin("auditTitle")}</h1>
        <p className="mt-1 text-sm text-[var(--muted)] leading-[1.65]">{tAdmin("auditSubtitle")}</p>
      </header>

      <AdminAuditOpsPanel
        adminHasTotp={adminProfile?.hasTotp ?? true}
        adminHasPasskey={(adminProfile?.passkeyCount ?? 0) > 0}
        initialHealth={health}
        initialLogs={auditPage.items}
        initialCursor={auditPage.nextCursor}
        stepUpFresh={stepUpFresh}
        copy={{
          opsHeading: tAdmin("opsHeading"),
          auditOutboxLabel: tAdmin("auditOutboxLabel"),
          emailOutboxLabel: tAdmin("emailOutboxLabel"),
          pendingLabel: tAdmin("pendingLabel"),
          sendingLabel: tAdmin("sendingLabel"),
          failedLabel: tAdmin("failedLabel"),
          deadLetterLabel: tAdmin("deadLetterLabel"),
          checkpointLabel: tAdmin("checkpointLabel"),
          noCheckpoint: tAdmin("noCheckpoint"),
          anchoredExternal: tAdmin("anchoredExternal"),
          localOnly: tAdmin("localOnly"),
          lockedUsersHeading: tAdmin("lockedUsersHeading"),
          noLockedUsers: tAdmin("noLockedUsers"),
          throttlesHeading: tAdmin("throttlesHeading"),
          noThrottles: tAdmin("noThrottles"),
          shardsHeading: tAdmin("shardsHeading"),
          shardLabel: tAdmin("shardLabel"),
          seqLabel: tAdmin("seqLabel"),
          drainAuditButton: tAdmin("drainAuditButton"),
          sweepEmailButton: tAdmin("sweepEmailButton"),
          createCheckpointButton: tAdmin("createCheckpointButton"),
          verifyChainButton: tAdmin("verifyChainButton"),
          verifyingChain: tAdmin("verifyingChain"),
          chainValidNotice: tAdmin("chainValidNotice"),
          chainInvalidNotice: tAdmin("chainInvalidNotice"),
          chainPartialNotice: tAdmin("chainPartialNotice"),
          opSuccessNotice: tAdmin("opSuccessNotice"),
          exportCsvButton: tAdmin("exportCsvButton"),
          exportJsonButton: tAdmin("exportJsonButton"),
          exportFail: tAdmin("exportFail"),
          exportRateLimited: tAdmin("exportRateLimited"),
          exportPartial: tAdmin("exportPartial"),
          filterModeLabel: tAdmin("filterModeLabel"),
          filterModeAll: tAdmin("filterModeAll"),
          filterModeShard: tAdmin("filterModeShard"),
          filterModeEvent: tAdmin("filterModeEvent"),
          filterModeActor: tAdmin("filterModeActor"),
          filterValueLabel: tAdmin("filterValueLabel"),
          applyFilter: tAdmin("applyFilter"),
          clearFilter: tAdmin("clearFilter"),
          ledgerHeading: tAdmin("ledgerHeading"),
          noLogs: tAdmin("noLogs"),
          colShardSeq: tAdmin("colShardSeq"),
          colTime: tAdmin("colTime"),
          colEvent: tAdmin("colEvent"),
          colActor: tAdmin("colActor"),
          colTarget: tAdmin("colTarget"),
          colOutcome: tAdmin("colOutcome"),
          colSignature: tAdmin("colSignature"),
          signedBadge: tSettings("signedBadge"),
          loadMore: tSettings("loadMore"),
          loading: tSettings("loading"),
          errors,
          stepUp: stepUpCopy,
        }}
      />
    </div>
  );
}
