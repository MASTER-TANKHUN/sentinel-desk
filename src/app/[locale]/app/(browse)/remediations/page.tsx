import { getTranslations } from "next-intl/server";
import { ListPager } from "@/components/domain/ListPager";
import {
  CreateRemediationForm,
  RemediationAdvanceButton,
} from "@/components/domain/RemediationPanel";
import { StatusBadge } from "@/components/domain/SeverityBadge";
import { WorkspaceRateLimited } from "@/components/domain/WorkspaceRateLimited";
import { listFindings } from "@/server/domain/findings";
import {
  buildRscReadContext,
  loadListPage,
  requireWorkspacePage,
} from "@/server/domain/page-session";
import { listRemediations } from "@/server/domain/remediations";
import type { RemediationStatus } from "@/server/domain/types";

export default async function RemediationsPage({
  params,
  searchParams,
}: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<{ cursor?: string }>;
}) {
  const [{ locale: rawLocale }, { cursor }] = await Promise.all([params, searchParams]);
  const normalizedLocale = rawLocale === "th" ? "th" : "en";
  const pagePath = `/${normalizedLocale}/app/remediations`;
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

  const [t, tWs, findingsRes, remRes] = await Promise.all([
    getTranslations({ locale, namespace: "remediations" }),
    getTranslations({ locale, namespace: "workspace" }),
    listFindings(ctx, { limit: 50 }),
    loadListPage(cursor, (c) => listRemediations(ctx, { limit: 50, cursor: c })),
  ]);

  const statusLabels: Record<RemediationStatus, string> = {
    open: tWs("status.open"),
    in_progress: tWs("status.in_progress"),
    completed: tWs("status.completed"),
    verified: tWs("status.verified"),
  };

  return (
    <div className="space-y-6">
      <header className="border-b border-[var(--line)] pb-4">
        <h1 className="font-display text-2xl font-bold">{t("title")}</h1>
        <p className="mt-1 text-sm text-[var(--muted)] leading-[1.65]">{t("subtitle")}</p>
      </header>

      {findingsRes.items.length === 0 ? (
        <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5">
          <p className="text-sm text-[var(--muted)]">{t("needFindingFirst")}</p>
        </section>
      ) : (
        <CreateRemediationForm
          findings={findingsRes.items.map((f) => ({ id: f.id, code: f.code, title: f.title }))}
          copy={{
            createTitle: t("createTitle"),
            findingLabel: t("findingLabel"),
            titleLabel: t("titleLabel"),
            priorityLabel: t("priorityLabel"),
            dueDateLabel: t("dueDateLabel"),
            notesLabel: t("notesLabel"),
            submit: t("submit"),
            saving: t("saving"),
            errorGeneric: t("errorGeneric"),
          }}
        />
      )}

      <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5">
        {remRes.items.length === 0 ? (
          <p className="text-sm text-[var(--muted)]">{t("empty")}</p>
        ) : (
          <ul className="divide-y divide-[var(--line)]">
            {remRes.items.map((rem) => (
              <li key={rem.id} className="py-3.5 flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono-data rounded-[4px] border border-[var(--line)] bg-[var(--paper-2)] px-1.5 py-0.5 text-xs uppercase">
                      {rem.priority}
                    </span>
                    <StatusBadge status={rem.status} label={statusLabels[rem.status]} />
                    {rem.dueDate ? (
                      <span className="font-mono-data text-xs text-[var(--muted)]">
                        {rem.dueDate.slice(0, 10)}
                      </span>
                    ) : null}
                  </div>
                  <p className="font-medium [overflow-wrap:anywhere]">{rem.title}</p>
                  {rem.notes ? (
                    <p className="text-xs text-[var(--muted)] [overflow-wrap:anywhere]">
                      {rem.notes}
                    </p>
                  ) : null}
                </div>
                <RemediationAdvanceButton
                  remediationId={rem.id}
                  remediationTitle={rem.title}
                  currentStatus={rem.status}
                  advancePrefix={t("advanceTo")}
                  statusLabels={statusLabels}
                  errorLabel={t("errorGeneric")}
                />
              </li>
            ))}
          </ul>
        )}
        <ListPager
          basePath={`/${locale}/app/remediations`}
          nextCursor={remRes.nextCursor}
          isFirstPage={!cursor}
          labels={{ aria: tWs("pagerAria"), first: tWs("pagerFirst"), next: tWs("pagerNext") }}
        />
      </section>
    </div>
  );
}
