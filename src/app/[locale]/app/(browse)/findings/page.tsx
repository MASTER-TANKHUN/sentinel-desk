import Link from "next/link";
import { getTranslations } from "next-intl/server";
import { ExportFindingsButtons } from "@/components/domain/ExportFindingsButtons";
import { CreateFindingForm } from "@/components/domain/FindingForms";
import { ListPager } from "@/components/domain/ListPager";
import { SeverityBadge, StatusBadge } from "@/components/domain/SeverityBadge";
import { WorkspaceRateLimited } from "@/components/domain/WorkspaceRateLimited";
import { listAssets } from "@/server/domain/assets";
import { listFindings } from "@/server/domain/findings";
import {
  buildRscReadContext,
  loadListPage,
  requireWorkspacePage,
} from "@/server/domain/page-session";
import type { FindingStatus } from "@/server/domain/types";

const STATUS_FILTERS: Array<FindingStatus | "all"> = [
  "all",
  "open",
  "triaged",
  "in_remediation",
  "mitigated",
  "verified",
];

export default async function FindingsPage({
  params,
  searchParams,
}: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<{ status?: string; cursor?: string }>;
}) {
  const [{ locale: rawLocale }, sp] = await Promise.all([params, searchParams]);
  const { cursor } = sp;
  const normalizedLocale = rawLocale === "th" ? "th" : "en";
  const pagePath = `/${normalizedLocale}/app/findings`;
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
  const ctx = buildRscReadContext(session);

  const selectedStatus =
    sp.status && STATUS_FILTERS.includes(sp.status as FindingStatus | "all") && sp.status !== "all"
      ? (sp.status as FindingStatus)
      : undefined;

  const [t, tWs, assetsRes, findingsRes] = await Promise.all([
    getTranslations({ locale, namespace: "findings" }),
    getTranslations({ locale, namespace: "workspace" }),
    listAssets(ctx, { archived: false, limit: 50 }),
    loadListPage(cursor, (c) =>
      listFindings(ctx, { status: selectedStatus, limit: 50, cursor: c }),
    ),
  ]);

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4 border-b border-[var(--line)] pb-4">
        <div className="min-w-0">
          <h1 className="font-display text-2xl font-bold">{t("title")}</h1>
          <p className="mt-1 text-sm text-[var(--muted)] leading-[1.65]">{t("subtitle")}</p>
        </div>
        <ExportFindingsButtons
          copy={{
            exportCsv: t("exportCsv"),
            exportSignedJson: t("exportSignedJson"),
            exportFail: t("exportFail"),
            exportRateLimited: t("exportRateLimited"),
            exportPartial: t.raw("exportPartial") as string,
          }}
        />
      </header>

      {assetsRes.items.length === 0 ? (
        <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5">
          <p className="text-sm text-[var(--muted)]">{t("needAssetFirst")}</p>
        </section>
      ) : (
        <CreateFindingForm
          locale={locale}
          assets={assetsRes.items.map((a) => ({ id: a.id, name: a.name }))}
          copy={{
            createTitle: t("createTitle"),
            selectAsset: t("selectAsset"),
            titleLabel: t("titleLabel"),
            strideLabel: t("strideLabel"),
            severityLabel: t("severityLabel"),
            cvssLabel: t("cvssLabel"),
            dueDateLabel: t("dueDateLabel"),
            pocLabel: t("pocLabel"),
            evidenceLabel: t("evidenceLabel"),
            submit: t("submit"),
            saving: t("saving"),
            createdBanner: t("createdBanner"),
            viewFinding: t("viewFinding"),
            evidenceTooLarge: t("evidenceTooLarge"),
            errorGeneric: t("errorGeneric"),
            strideLabels: {
              spoofing: tWs("stride.spoofing"),
              tampering: tWs("stride.tampering"),
              repudiation: tWs("stride.repudiation"),
              information_disclosure: tWs("stride.information_disclosure"),
              denial_of_service: tWs("stride.denial_of_service"),
              elevation_of_privilege: tWs("stride.elevation_of_privilege"),
            },
            severityLabels: {
              critical: tWs("severity.critical"),
              high: tWs("severity.high"),
              medium: tWs("severity.medium"),
              low: tWs("severity.low"),
            },
          }}
        />
      )}

      <nav aria-label={t("filterAria")} className="flex flex-wrap gap-1.5">
        {STATUS_FILTERS.map((st) => {
          const active = (st === "all" && !selectedStatus) || st === selectedStatus;
          const href =
            st === "all" ? `/${locale}/app/findings` : `/${locale}/app/findings?status=${st}`;
          return (
            <Link
              key={st}
              href={href}
              aria-current={active ? "true" : undefined}
              className={`rounded-[4px] border px-3 py-1 text-xs font-medium ${
                active
                  ? "border-[var(--accent-fill)] bg-[var(--accent-fill)] text-[var(--accent-contrast)]"
                  : "border-[var(--line)] bg-[var(--surface)] text-[var(--ink)] hover:border-[var(--line-strong)]"
              }`}
            >
              {st === "all" ? t("filterAll") : tWs(`status.${st}`)}
            </Link>
          );
        })}
      </nav>

      <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5">
        {findingsRes.items.length === 0 ? (
          <p className="text-sm text-[var(--muted)]">{t("empty")}</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-[var(--line-strong)] text-xs text-[var(--muted)]">
                  <th scope="col" className="py-2 pr-3 font-medium">
                    {tWs("colId")}
                  </th>
                  <th scope="col" className="py-2 pr-3 font-medium">
                    {t("titleLabel")}
                  </th>
                  <th scope="col" className="py-2 pr-3 font-medium">
                    {t("severityLabel")}
                  </th>
                  <th scope="col" className="py-2 pr-3 font-medium">
                    {tWs("colCvss")}
                  </th>
                  <th scope="col" className="py-2 font-medium">
                    {tWs("colStatus")}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--line)]">
                {findingsRes.items.map((f) => (
                  <tr key={f.id}>
                    <td className="font-mono-data py-3 pr-3 text-xs whitespace-nowrap">{f.code}</td>
                    <td className="py-3 pr-3 min-w-[200px]">
                      <Link
                        href={`/${locale}/app/findings/${f.id}`}
                        className="font-medium underline decoration-[var(--line-strong)] hover:text-[var(--accent-ink)] [overflow-wrap:anywhere]"
                      >
                        {f.title}
                      </Link>
                    </td>
                    <td className="py-3 pr-3">
                      <SeverityBadge severity={f.severity} label={tWs(`severity.${f.severity}`)} />
                    </td>
                    <td className="font-mono-data py-3 pr-3 text-xs">{f.cvssScore.toFixed(1)}</td>
                    <td className="py-3">
                      <StatusBadge status={f.status} label={tWs(`status.${f.status}`)} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <ListPager
          basePath={`/${locale}/app/findings`}
          query={{ status: selectedStatus }}
          nextCursor={findingsRes.nextCursor}
          isFirstPage={!cursor}
          labels={{ aria: tWs("pagerAria"), first: tWs("pagerFirst"), next: tWs("pagerNext") }}
        />
      </section>
    </div>
  );
}
