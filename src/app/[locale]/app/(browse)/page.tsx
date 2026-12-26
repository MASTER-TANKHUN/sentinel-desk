import { Clock, ShieldCheck } from "lucide-react";
import Link from "next/link";
import { getTranslations } from "next-intl/server";
import { SeverityBadge, StatusBadge } from "@/components/domain/SeverityBadge";
import { WorkspaceRateLimited } from "@/components/domain/WorkspaceRateLimited";
import { loadWorkspaceDashboard } from "@/server/domain/dashboard";
import { requireWorkspacePage } from "@/server/domain/page-session";
import type { FindingSeverity } from "@/server/domain/types";

const SEVERITY_ORDER: FindingSeverity[] = ["critical", "high", "medium", "low"];

export default async function WorkspaceDashboardPage({
  params,
}: {
  params: Promise<{ locale: string }>;
}) {
  const { locale: rawLocale } = await params;
  const pagePath = `/${rawLocale === "th" ? "th" : "en"}/app`;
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

  const [t, tShell, data] = await Promise.all([
    getTranslations({ locale, namespace: "workspace" }),
    getTranslations({ locale, namespace: "appShell" }),
    loadWorkspaceDashboard(session),
  ]);

  return (
    <div className="space-y-6">
      <header className="border-b border-[var(--line)] pb-4">
        <h1 className="font-display text-2xl font-bold">{t("title")}</h1>
        <p className="mt-1 text-sm text-[var(--muted)] leading-[1.65]">{t("subtitle")}</p>
      </header>

      <section
        aria-label={t("summaryAria")}
        className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4"
      >
        <div className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-4">
          <p className="text-xs text-[var(--muted)]">{t("openFindings")}</p>
          <p className="font-mono-data mt-2 text-2xl font-bold">{data.openFindingCount}</p>
        </div>
        <div className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-4">
          <p className="text-xs text-[var(--muted)]">{t("verifiedFindings")}</p>
          <p className="font-mono-data mt-2 text-2xl font-bold text-[var(--status-verified)]">
            {data.verifiedFindingCount}
          </p>
        </div>
        <div className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-4">
          <p className="text-xs text-[var(--muted)]">{t("activeAssets")}</p>
          <p className="font-mono-data mt-2 text-2xl font-bold">{data.assetCount}</p>
          <p className="mt-1 text-xs text-[var(--muted)]">
            {t("criticalAssets")}: <span className="font-mono-data">{data.criticalAssetCount}</span>
          </p>
        </div>
        <div className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-4">
          <p className="text-xs text-[var(--muted)]">{t("openRemediations")}</p>
          <p className="font-mono-data mt-2 text-2xl font-bold">{data.openRemediationCount}</p>
        </div>
      </section>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5 space-y-4">
          <h2 className="font-display text-base font-bold">{t("severityBreakdown")}</h2>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            {SEVERITY_ORDER.map((sev) => (
              <div
                key={sev}
                className="flex items-center justify-between gap-2 rounded-[4px] border border-[var(--line)] bg-[var(--paper)] px-3 py-2.5"
              >
                <SeverityBadge severity={sev} label={t(`severity.${sev}`)} />
                <span className="font-mono-data text-lg font-bold">
                  {data.findingCountsBySeverity[sev]}
                </span>
              </div>
            ))}
          </div>
        </section>

        <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5 space-y-4">
          <div className="flex items-center gap-2">
            <ShieldCheck
              className="h-4 w-4 shrink-0 text-[var(--status-verified)]"
              aria-hidden="true"
            />
            <h2 className="font-display text-base font-bold">{t("securityPosture")}</h2>
          </div>
          <dl className="grid grid-cols-1 gap-3 sm:grid-cols-2 text-xs">
            <div className="rounded-[4px] border border-[var(--line)] bg-[var(--paper)] p-3">
              <dt className="text-[var(--muted)]">{tShell("mfaMethod")}</dt>
              <dd className="mt-1 text-sm font-semibold">
                {tShell(`mfaMethods.${data.securityPosture.mfaMethod}`)}
              </dd>
            </div>
            <div className="rounded-[4px] border border-[var(--line)] bg-[var(--paper)] p-3">
              <dt className="text-[var(--muted)]">{t("registeredPasskeys")}</dt>
              <dd className="font-mono-data mt-1 text-sm font-semibold">
                {data.securityPosture.passkeyCount}
              </dd>
            </div>
            <div className="rounded-[4px] border border-[var(--line)] bg-[var(--paper)] p-3">
              <dt className="text-[var(--muted)]">{t("activeSessions")}</dt>
              <dd className="font-mono-data mt-1 text-sm font-semibold">
                {data.securityPosture.activeSessionCount}
              </dd>
            </div>
            <div className="rounded-[4px] border border-[var(--line)] bg-[var(--paper)] p-3">
              <dt className="text-[var(--muted)]">{t("uaAlerts")}</dt>
              <dd className="font-mono-data mt-1 text-sm font-semibold">
                {data.securityPosture.uaAlertCount}
              </dd>
            </div>
          </dl>
        </section>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5 space-y-3">
          <div className="flex items-center gap-2">
            <Clock className="h-4 w-4 shrink-0 text-[var(--accent)]" aria-hidden="true" />
            <h2 className="font-display text-base font-bold">{t("slaWatch")}</h2>
          </div>
          {data.upcomingSlaFindings.length === 0 ? (
            <p className="text-sm text-[var(--muted)]">{t("noSla")}</p>
          ) : (
            <ul className="divide-y divide-[var(--line)]">
              {data.upcomingSlaFindings.map((f) => (
                <li key={f.id} className="py-2.5 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <Link
                      href={`/${locale}/app/findings/${f.id}`}
                      className="text-sm font-medium underline decoration-[var(--line-strong)] hover:text-[var(--accent-ink)] [overflow-wrap:anywhere]"
                    >
                      <span className="font-mono-data mr-2 text-xs text-[var(--muted)]">
                        {f.code}
                      </span>
                      {f.title}
                    </Link>
                  </div>
                  <span className="font-mono-data shrink-0 text-xs text-[var(--muted)]">
                    {f.dueDate?.slice(0, 10)}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5 space-y-3">
          <h2 className="font-display text-base font-bold">{t("recentAudit")}</h2>
          {data.recentAuditEvents.length === 0 ? (
            <p className="text-sm text-[var(--muted)]">{t("noAudit")}</p>
          ) : (
            <ul className="divide-y divide-[var(--line)]">
              {data.recentAuditEvents.map((ev) => (
                <li key={ev.id} className="py-2 flex items-center justify-between gap-2 text-xs">
                  <div className="min-w-0">
                    <p className="font-mono-data font-medium truncate">{ev.eventType}</p>
                    <p className="font-mono-data text-[var(--muted)] truncate">
                      {ev.targetType}:{ev.targetId.slice(0, 18)}
                    </p>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    {ev.signed ? (
                      <span className="rounded-[4px] border border-[var(--status-verified)] px-1.5 py-0.5 text-[11px] font-medium text-[var(--status-verified)]">
                        {t("signedBadge")}
                      </span>
                    ) : null}
                    <span className="font-mono-data text-[var(--muted)]">
                      {ev.createdAt.slice(0, 16).replace("T", " ")}
                    </span>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5 space-y-3">
        <h2 className="font-display text-base font-bold">{t("recentFindings")}</h2>
        {data.recentFindings.length === 0 ? (
          <p className="text-sm text-[var(--muted)]">{t("noFindings")}</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-[var(--line-strong)] text-xs text-[var(--muted)]">
                  <th scope="col" className="py-2 pr-3 font-medium">
                    {t("colId")}
                  </th>
                  <th scope="col" className="py-2 pr-3 font-medium">
                    {t("colTitle")}
                  </th>
                  <th scope="col" className="py-2 pr-3 font-medium">
                    {t("colSeverity")}
                  </th>
                  <th scope="col" className="py-2 pr-3 font-medium">
                    {t("colCvss")}
                  </th>
                  <th scope="col" className="py-2 font-medium">
                    {t("colStatus")}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--line)]">
                {data.recentFindings.map((f) => (
                  <tr key={f.id}>
                    <td className="font-mono-data py-2.5 pr-3 text-xs whitespace-nowrap">
                      {f.code}
                    </td>
                    <td className="py-2.5 pr-3 min-w-[200px]">
                      <Link
                        href={`/${locale}/app/findings/${f.id}`}
                        className="font-medium underline decoration-[var(--line-strong)] hover:text-[var(--accent-ink)] [overflow-wrap:anywhere]"
                      >
                        {f.title}
                      </Link>
                    </td>
                    <td className="py-2.5 pr-3">
                      <SeverityBadge severity={f.severity} label={t(`severity.${f.severity}`)} />
                    </td>
                    <td className="font-mono-data py-2.5 pr-3 text-xs">{f.cvssScore.toFixed(1)}</td>
                    <td className="py-2.5">
                      <StatusBadge status={f.status} label={t(`status.${f.status}`)} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
