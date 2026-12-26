import { getTranslations } from "next-intl/server";
import {
  ChecklistItemStatusControl,
  CreateChecklistForm,
} from "@/components/domain/ChecklistPanel";
import { ListPager } from "@/components/domain/ListPager";
import { WorkspaceRateLimited } from "@/components/domain/WorkspaceRateLimited";
import { listAssets } from "@/server/domain/assets";
import { listChecklists } from "@/server/domain/checklists";
import {
  buildRscReadContext,
  loadListPage,
  requireWorkspacePage,
} from "@/server/domain/page-session";
import type { ChecklistItemStatus } from "@/server/domain/types";

export default async function ChecklistsPage({
  params,
  searchParams,
}: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<{ cursor?: string }>;
}) {
  const [{ locale: rawLocale }, { cursor }] = await Promise.all([params, searchParams]);
  const normalizedLocale = rawLocale === "th" ? "th" : "en";
  const pagePath = `/${normalizedLocale}/app/checklists`;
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

  const [t, tWs, assetsRes, checklistsRes] = await Promise.all([
    getTranslations({ locale, namespace: "checklists" }),
    getTranslations({ locale, namespace: "workspace" }),
    listAssets(ctx, { archived: false, limit: 50 }),
    loadListPage(cursor, (c) => listChecklists(ctx, { limit: 50, cursor: c })),
  ]);

  const itemLabels: Record<ChecklistItemStatus, string> = {
    pending: t("itemStatus.pending"),
    pass: t("itemStatus.pass"),
    fail: t("itemStatus.fail"),
    na: t("itemStatus.na"),
  };

  return (
    <div className="space-y-6">
      <header className="border-b border-[var(--line)] pb-4">
        <h1 className="font-display text-2xl font-bold">{t("title")}</h1>
        <p className="mt-1 text-sm text-[var(--muted)] leading-[1.65]">{t("subtitle")}</p>
      </header>

      <CreateChecklistForm
        assets={assetsRes.items.map((a) => ({ id: a.id, name: a.name }))}
        copy={{
          createTitle: t("createTitle"),
          titleLabel: t("titleLabel"),
          titlePlaceholder: t("titlePlaceholder"),
          standardLabel: t("standardLabel"),
          standardCustom: t("standardCustom"),
          assetLabel: t("assetLabel"),
          noAsset: t("noAsset"),
          submit: t("submit"),
          saving: t("saving"),
          errorGeneric: t("errorGeneric"),
          templateItems: [
            { id: "v6.3.3", title: t("template.v633") },
            { id: "v8.2.1", title: t("template.v821") },
            { id: "v11.3.1", title: t("template.v1131") },
            { id: "v16.2.1", title: t("template.v1621") },
          ],
        }}
      />

      {checklistsRes.items.length === 0 ? (
        <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5">
          <p className="text-sm text-[var(--muted)]">{t("empty")}</p>
        </section>
      ) : (
        <div className="space-y-4">
          {checklistsRes.items.map((chk) => {
            const passCount = chk.items.filter((i) => i.status === "pass").length;
            return (
              <section
                key={chk.id}
                className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5 space-y-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--line)] pb-3">
                  <h2 className="font-display min-w-0 text-base font-bold [overflow-wrap:anywhere]">
                    {chk.title}
                  </h2>
                  <div className="flex shrink-0 items-center gap-2 text-xs">
                    <span className="font-mono-data rounded-[4px] border border-[var(--line)] bg-[var(--paper-2)] px-2 py-0.5">
                      {chk.standard}
                    </span>
                    <span className="font-mono-data text-[var(--muted)]">
                      {passCount}/{chk.items.length}
                    </span>
                  </div>
                </div>
                <ul className="divide-y divide-[var(--line)]">
                  {chk.items.map((item) => (
                    <li
                      key={item.id}
                      className="py-2.5 flex flex-wrap items-center justify-between gap-3"
                    >
                      <div className="min-w-0 text-sm">
                        <span className="font-mono-data mr-2 text-xs text-[var(--muted)]">
                          {item.id}
                        </span>
                        <span className="[overflow-wrap:anywhere]">{item.title}</span>
                      </div>
                      <ChecklistItemStatusControl
                        checklistId={chk.id}
                        itemId={item.id}
                        itemTitle={item.title}
                        currentStatus={item.status}
                        labels={itemLabels}
                        errorLabel={t("errorGeneric")}
                      />
                    </li>
                  ))}
                </ul>
              </section>
            );
          })}
        </div>
      )}
      <ListPager
        basePath={`/${locale}/app/checklists`}
        nextCursor={checklistsRes.nextCursor}
        isFirstPage={!cursor}
        labels={{ aria: tWs("pagerAria"), first: tWs("pagerFirst"), next: tWs("pagerNext") }}
      />
    </div>
  );
}
