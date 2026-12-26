import Link from "next/link";
import { getTranslations } from "next-intl/server";
import { ArchiveAssetButton, CreateAssetForm } from "@/components/domain/AssetForms";
import { ListPager } from "@/components/domain/ListPager";
import { SeverityBadge } from "@/components/domain/SeverityBadge";
import { WorkspaceRateLimited } from "@/components/domain/WorkspaceRateLimited";
import { listAssets } from "@/server/domain/assets";
import {
  buildRscReadContext,
  loadListPage,
  requireWorkspacePage,
} from "@/server/domain/page-session";

export default async function AssetsPage({
  params,
  searchParams,
}: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<{ cursor?: string }>;
}) {
  const [{ locale: rawLocale }, { cursor }] = await Promise.all([params, searchParams]);
  const normalizedLocale = rawLocale === "th" ? "th" : "en";
  const pagePath = `/${normalizedLocale}/app/assets`;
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

  const [t, tWs, result] = await Promise.all([
    getTranslations({ locale, namespace: "assets" }),
    getTranslations({ locale, namespace: "workspace" }),
    loadListPage(cursor, (c) =>
      listAssets(buildRscReadContext(session), { archived: false, limit: 50, cursor: c }),
    ),
  ]);

  return (
    <div className="space-y-6">
      <header className="border-b border-[var(--line)] pb-4">
        <h1 className="font-display text-2xl font-bold">{t("title")}</h1>
        <p className="mt-1 text-sm text-[var(--muted)] leading-[1.65]">{t("subtitle")}</p>
      </header>

      <CreateAssetForm
        copy={{
          createTitle: t("createTitle"),
          name: t("name"),
          namePlaceholder: t("namePlaceholder"),
          targetHost: t("targetHost"),
          assetType: t("assetType"),
          environment: t("environment"),
          criticality: t("criticality"),
          exposure: t("exposure"),
          description: t("description"),
          submit: t("submit"),
          saving: t("saving"),
          errorGeneric: t("errorGeneric"),
          typeLabels: {
            api: t("types.api"),
            web_app: t("types.web_app"),
            mobile: t("types.mobile"),
            infrastructure: t("types.infrastructure"),
            cloud: t("types.cloud"),
            repository: t("types.repository"),
          },
          envLabels: {
            production: t("environments.production"),
            staging: t("environments.staging"),
            development: t("environments.development"),
            internal: t("environments.internal"),
          },
          criticalityLabels: {
            critical: tWs("severity.critical"),
            high: tWs("severity.high"),
            medium: tWs("severity.medium"),
            low: tWs("severity.low"),
          },
          exposureLabels: {
            internet: t("exposures.internet"),
            internal: t("exposures.internal"),
            restricted: t("exposures.restricted"),
          },
        }}
      />

      <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5">
        {result.items.length === 0 ? (
          <p className="text-sm text-[var(--muted)]">{t("empty")}</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-[var(--line-strong)] text-xs text-[var(--muted)]">
                  <th scope="col" className="py-2 pr-3 font-medium">
                    {t("name")}
                  </th>
                  <th scope="col" className="py-2 pr-3 font-medium">
                    {t("targetHost")}
                  </th>
                  <th scope="col" className="py-2 pr-3 font-medium">
                    {t("environment")}
                  </th>
                  <th scope="col" className="py-2 pr-3 font-medium">
                    {t("criticality")}
                  </th>
                  <th scope="col" className="py-2 text-right font-medium">
                    {t("archive")}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--line)]">
                {result.items.map((asset) => (
                  <tr key={asset.id}>
                    <td className="py-3 pr-3 min-w-[160px]">
                      <Link
                        href={`/${locale}/app/assets/${asset.id}`}
                        className="font-medium underline decoration-[var(--line-strong)] hover:text-[var(--accent-ink)] [overflow-wrap:anywhere]"
                      >
                        {asset.name}
                      </Link>
                    </td>
                    <td className="font-mono-data py-3 pr-3 text-xs break-all">
                      {asset.targetHost}
                    </td>
                    <td className="py-3 pr-3 text-xs">{t(`environments.${asset.environment}`)}</td>
                    <td className="py-3 pr-3">
                      <SeverityBadge
                        severity={asset.criticality}
                        label={tWs(`severity.${asset.criticality}`)}
                      />
                    </td>
                    <td className="py-3 text-right">
                      <ArchiveAssetButton
                        assetId={asset.id}
                        assetName={asset.name}
                        label={t("archive")}
                        errorLabel={t("errorGeneric")}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <ListPager
          basePath={`/${locale}/app/assets`}
          nextCursor={result.nextCursor}
          isFirstPage={!cursor}
          labels={{ aria: tWs("pagerAria"), first: tWs("pagerFirst"), next: tWs("pagerNext") }}
        />
      </section>
    </div>
  );
}
