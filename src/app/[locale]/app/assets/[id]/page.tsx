import Link from "next/link";
import { notFound } from "next/navigation";
import { getTranslations } from "next-intl/server";
import { SeverityBadge, StatusBadge } from "@/components/domain/SeverityBadge";
import { WorkspaceRateLimited } from "@/components/domain/WorkspaceRateLimited";
import { getAsset } from "@/server/domain/assets";
import { listFindings } from "@/server/domain/findings";
import {
  buildRscReadContext,
  buildSafeDetailNextPath,
  requireWorkspacePage,
} from "@/server/domain/page-session";
import { DomainError } from "@/server/domain/types";

export default async function AssetDetailPage({
  params,
}: {
  params: Promise<{ locale: string; id: string }>;
}) {
  const { locale: rawLocale, id } = await params;
  const normalizedLocale = rawLocale === "th" ? "th" : "en";
  const safePath = buildSafeDetailNextPath(normalizedLocale, "assets", id);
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

  let asset: Awaited<ReturnType<typeof getAsset>>;
  try {
    asset = await getAsset(ctx, id);
  } catch (err) {
    if (err instanceof DomainError && err.status === 404) {
      notFound();
    }
    throw err;
  }

  const [t, tWs, linkedFindings] = await Promise.all([
    getTranslations({ locale, namespace: "assets" }),
    getTranslations({ locale, namespace: "workspace" }),
    listFindings(ctx, { assetId: asset.id, limit: 50 }),
  ]);

  return (
    <div className="max-w-3xl space-y-6">
      <Link
        href={`/${locale}/app/assets`}
        className="inline-block text-xs font-medium text-[var(--muted)] underline"
      >
        {t("backToList")}
      </Link>

      <header className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-6 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h1 className="font-display min-w-0 text-2xl font-bold [overflow-wrap:anywhere]">
            {asset.name}
          </h1>
          <SeverityBadge
            severity={asset.criticality}
            label={tWs(`severity.${asset.criticality}`)}
          />
        </div>
        <p className="font-mono-data text-xs text-[var(--muted)] break-all">{asset.targetHost}</p>
        <dl className="grid grid-cols-1 gap-4 border-t border-[var(--line)] pt-4 text-xs sm:grid-cols-3">
          <div>
            <dt className="text-[var(--muted)]">{t("assetType")}</dt>
            <dd className="mt-1 font-medium">{t(`types.${asset.assetType}`)}</dd>
          </div>
          <div>
            <dt className="text-[var(--muted)]">{t("environment")}</dt>
            <dd className="mt-1 font-medium">{t(`environments.${asset.environment}`)}</dd>
          </div>
          <div>
            <dt className="text-[var(--muted)]">{t("exposure")}</dt>
            <dd className="mt-1 font-medium">{t(`exposures.${asset.exposure}`)}</dd>
          </div>
        </dl>
        {asset.description ? (
          <p className="border-t border-[var(--line)] pt-3 text-sm leading-[1.65] [overflow-wrap:anywhere]">
            {asset.description}
          </p>
        ) : null}
      </header>

      <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5 space-y-3">
        <h2 className="font-display text-base font-bold">{t("linkedFindings")}</h2>
        {linkedFindings.items.length === 0 ? (
          <p className="text-sm text-[var(--muted)]">{tWs("noFindings")}</p>
        ) : (
          <ul className="divide-y divide-[var(--line)]">
            {linkedFindings.items.map((f) => (
              <li key={f.id} className="py-2.5 flex flex-wrap items-center justify-between gap-3">
                <Link
                  href={`/${locale}/app/findings/${f.id}`}
                  className="min-w-0 text-sm font-medium underline decoration-[var(--line-strong)] hover:text-[var(--accent-ink)] [overflow-wrap:anywhere]"
                >
                  <span className="font-mono-data mr-2 text-xs text-[var(--muted)]">{f.code}</span>
                  {f.title}
                </Link>
                <div className="flex items-center gap-2 shrink-0">
                  <SeverityBadge severity={f.severity} label={tWs(`severity.${f.severity}`)} />
                  <StatusBadge status={f.status} label={tWs(`status.${f.status}`)} />
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
