import Link from "next/link";
import { notFound } from "next/navigation";
import { getTranslations } from "next-intl/server";
import {
  FindingTransitionControl,
  RestrictedEvidencePanel,
} from "@/components/domain/FindingForms";
import { SafeMarkdownView } from "@/components/domain/SafeMarkdownView";
import { SeverityBadge, StatusBadge } from "@/components/domain/SeverityBadge";
import { WorkspaceRateLimited } from "@/components/domain/WorkspaceRateLimited";
import { getAuthErrorMessages } from "@/lib/auth-messages";
import { getStepUpBoxCopy } from "@/lib/step-up-copy";
import { getUserProfile } from "@/server/account/profile";
import { getFinding } from "@/server/domain/findings";
import {
  buildRscReadContext,
  buildSafeDetailNextPath,
  requireWorkspacePage,
} from "@/server/domain/page-session";
import { listRemediations } from "@/server/domain/remediations";
import { DomainError, type FindingStatus } from "@/server/domain/types";

export default async function FindingDetailPage({
  params,
}: {
  params: Promise<{ locale: string; id: string }>;
}) {
  const { locale: rawLocale, id } = await params;
  const normalizedLocale = rawLocale === "th" ? "th" : "en";
  const safePath = buildSafeDetailNextPath(normalizedLocale, "findings", id);
  const page = await requireWorkspacePage(rawLocale, safePath);
  if (!page.ok) {
    return (
      <WorkspaceRateLimited
        locale={page.locale}
        retryAfterSeconds={page.retryAfterSeconds}
        retryHref={safePath}
      />
    );
  }
  const { locale, session } = page;
  const ctx = buildRscReadContext(session);

  let finding: Awaited<ReturnType<typeof getFinding>>;
  try {
    finding = await getFinding(ctx, id);
  } catch (err) {
    if (err instanceof DomainError && err.status === 404) {
      notFound();
    }
    throw err;
  }

  const [t, tWs, remediationsRes, profile, errors] = await Promise.all([
    getTranslations({ locale, namespace: "findings" }),
    getTranslations({ locale, namespace: "workspace" }),
    listRemediations(ctx, { findingId: finding.id, limit: 50 }),
    finding.hasRestrictedEvidence ? getUserProfile(session.uid) : Promise.resolve(null),
    finding.hasRestrictedEvidence ? getAuthErrorMessages(locale) : Promise.resolve(null),
  ]);
  const stepUpCopy = errors ? await getStepUpBoxCopy(locale, errors) : undefined;

  const statusLabels: Record<FindingStatus, string> = {
    open: tWs("status.open"),
    triaged: tWs("status.triaged"),
    in_remediation: tWs("status.in_remediation"),
    mitigated: tWs("status.mitigated"),
    verified: tWs("status.verified"),
  };

  return (
    <article className="max-w-[65ch] space-y-6">
      <Link
        href={`/${locale}/app/findings`}
        className="inline-block text-xs font-medium text-[var(--muted)] underline"
      >
        {t("backToList")}
      </Link>

      <header className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-6 space-y-4">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-mono-data text-xs text-[var(--muted)]">{finding.code}</span>
          <SeverityBadge severity={finding.severity} label={tWs(`severity.${finding.severity}`)} />
          <StatusBadge status={finding.status} label={statusLabels[finding.status]} />
          <span className="font-mono-data text-xs text-[var(--muted)]">
            CVSS {finding.cvssScore.toFixed(1)}
          </span>
        </div>

        <h1 className="font-display text-2xl font-bold [overflow-wrap:anywhere]">
          {finding.title}
        </h1>

        <dl className="grid grid-cols-1 gap-4 border-t border-[var(--line)] pt-4 text-xs sm:grid-cols-2">
          <div>
            <dt className="text-[var(--muted)]">{t("strideLabel")}</dt>
            <dd className="mt-1 font-medium">{tWs(`stride.${finding.strideCategory}`)}</dd>
          </div>
          <div>
            <dt className="text-[var(--muted)]">{t("dueDateLabel")}</dt>
            <dd className="font-mono-data mt-1">{finding.dueDate ?? "—"}</dd>
          </div>
        </dl>
      </header>

      <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-6 space-y-3">
        <h2 className="font-display text-base font-bold">{t("pocHeading")}</h2>
        <SafeMarkdownView
          markdown={finding.pocMarkdown}
          emptyLabel={t("noPoc")}
          imageBlockedLabel={t("imageBlocked")}
        />
      </section>

      <RestrictedEvidencePanel
        findingId={finding.id}
        hasRestrictedEvidence={finding.hasRestrictedEvidence}
        hasTotp={Boolean(profile?.hasTotp)}
        hasPasskey={(profile?.passkeyCount ?? 0) > 0}
        stepUpCopy={stepUpCopy}
        copy={{
          evidenceHeading: t("evidenceHeading"),
          evidenceMasked: t("evidenceMasked"),
          revealButton: t("revealButton"),
          revealing: t("revealing"),
          hideButton: t("hideButton"),
          auditDigestLabel: t("auditDigestLabel"),
          noEvidence: t("noEvidence"),
          errorGeneric: t("errorGeneric"),
          errorStepUp: t("errorStepUp"),
        }}
      />

      {finding.remediationSummary.trim().length > 0 ? (
        <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5 space-y-2">
          <h2 className="font-display text-base font-bold">{t("summaryHeading")}</h2>
          <p className="text-sm leading-[1.65] whitespace-pre-wrap [overflow-wrap:anywhere] text-[var(--ink)]">
            {finding.remediationSummary}
          </p>
        </section>
      ) : null}

      <FindingTransitionControl
        key={`${finding.id}:${finding.version}`}
        findingId={finding.id}
        currentStatus={finding.status}
        currentVersion={finding.version}
        initialSummary={finding.remediationSummary}
        statusLabels={statusLabels}
        copy={{
          lifecycleHeading: t("lifecycleHeading"),
          summaryLabel: t("summaryLabel"),
          summaryRequiredHint: t("summaryRequiredHint"),
          transitionTo: t("transitionTo"),
          errorGeneric: t("errorGeneric"),
        }}
      />

      <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5 space-y-3">
        <h2 className="font-display text-base font-bold">{t("linkedRemediations")}</h2>
        {remediationsRes.items.length === 0 ? (
          <p className="text-sm text-[var(--muted)]">—</p>
        ) : (
          <ul className="divide-y divide-[var(--line)]">
            {remediationsRes.items.map((rem) => (
              <li key={rem.id} className="py-2.5 flex items-center justify-between gap-3">
                <span className="min-w-0 text-sm font-medium [overflow-wrap:anywhere]">
                  {rem.title}
                </span>
                <StatusBadge status={rem.status} label={tWs(`status.${rem.status}`)} />
              </li>
            ))}
          </ul>
        )}
      </section>
    </article>
  );
}
