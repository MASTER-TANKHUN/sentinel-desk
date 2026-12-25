import { ArrowLeft, ArrowRight, ArrowUpRight, CheckCircle2, ShieldAlert } from "lucide-react";
import type { Metadata } from "next";
import { headers } from "next/headers";
import { hasLocale } from "next-intl";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { STACK_LICENSE_SPECS } from "@/components/public/demo-fixtures";
import { PublicShell } from "@/components/public/PublicShell";
import { routing } from "@/i18n/routing";
import {
  buildCreditsJsonLd,
  buildPublicMetadata,
  CREATOR_GITHUB_URL,
  CREATOR_HANDLE,
  SECUREAUTH_REPO_URL,
  serializeJsonLd,
} from "@/lib/seo";

function resolveLocale(raw: string): "en" | "th" {
  return hasLocale(routing.locales, raw) ? raw : routing.defaultLocale;
}

export async function generateMetadata({
  params,
}: {
  params: Promise<{ locale: string }>;
}): Promise<Metadata> {
  const { locale } = await params;
  const resolvedLocale = resolveLocale(locale);
  const t = await getTranslations({ locale: resolvedLocale, namespace: "credits" });

  return buildPublicMetadata({
    locale: resolvedLocale,
    routePath: "/credits",
    title: t("metaTitle"),
    description: t("metaDescription"),
  });
}

export default async function CreditsPage({ params }: { params: Promise<{ locale: string }> }) {
  const [reqHeaders, { locale }] = await Promise.all([headers(), params]);
  const resolvedLocale = resolveLocale(locale);
  const nonce = reqHeaders.get("x-nonce") ?? undefined;
  setRequestLocale(resolvedLocale);

  const [t, tNav] = await Promise.all([
    getTranslations({ locale: resolvedLocale, namespace: "credits" }),
    getTranslations({ locale: resolvedLocale, namespace: "publicNav" }),
  ]);
  const jsonLd = serializeJsonLd(buildCreditsJsonLd(resolvedLocale));
  const isThai = resolvedLocale === "th";

  const milestones = [
    { index: "01", title: t("milestone1Title"), detail: t("milestone1Detail") },
    { index: "02", title: t("milestone2Title"), detail: t("milestone2Detail") },
    { index: "03", title: t("milestone3Title"), detail: t("milestone3Detail") },
    { index: "04", title: t("milestone4Title"), detail: t("milestone4Detail") },
    { index: "05", title: t("milestone5Title"), detail: t("milestone5Detail") },
  ];

  const inCodePoints = [t("scopeInCode1"), t("scopeInCode2"), t("scopeInCode3")];
  const outOfBandPoints = [t("scopeOutOfBand1"), t("scopeOutOfBand2"), t("scopeOutOfBand3")];

  return (
    <PublicShell locale={resolvedLocale} activeRoute="/credits">
      <script
        type="application/ld+json"
        nonce={nonce}
        // biome-ignore lint/security/noDangerouslySetInnerHtml: ASVS V1.2 JSON-LD escaped via serializeJsonLd() with per-request CSP nonce
        dangerouslySetInnerHTML={{ __html: jsonLd }}
      />

      {/* Read Mode: clean 65ch single-column measure on crisp neutral paper with open hairline rules */}
      <article className="mx-auto max-w-[var(--measure)] px-4 sm:px-6 py-12 sm:py-16 space-y-12">
        <header className="space-y-3 border-b border-[var(--line-strong)] pb-8">
          <p
            className={`font-mono-data text-xs font-medium text-[var(--accent-ink)] ${
              isThai ? "" : "tracking-wider uppercase"
            }`}
          >
            {t("eyebrow")}
          </p>
          <h1
            className={`font-display text-3xl sm:text-4xl font-bold text-[var(--ink)] ${
              isThai ? "leading-[1.3]" : "leading-[1.12] tracking-[-0.02em]"
            }`}
          >
            {t("title")}
          </h1>
          <p className="text-base text-[var(--muted)] leading-[1.65]">{t("subtitle")}</p>
        </header>

        {/* Creator Attribution (Global Constraint #9: Master T / MASTER-TANKHUN only) */}
        <section className="space-y-4">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h2 className="font-display text-xl font-bold text-[var(--ink)]">{CREATOR_HANDLE}</h2>
            <p className="text-xs font-medium text-[var(--muted)]">{t("creatorRole")}</p>
          </div>
          <p className="text-sm sm:text-base text-[var(--ink)] leading-[1.65]">{t("creatorBio")}</p>
          <div className="pt-1 flex flex-wrap items-center gap-3 text-sm">
            <a
              href={CREATOR_GITHUB_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-1.5 font-medium text-[var(--ink)] hover:bg-[var(--surface)]"
            >
              <span>{t("githubLabel")}</span>
              <ArrowUpRight className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span className="sr-only">{tNav("opensNewTab")}</span>
            </a>
            <a
              href={SECUREAUTH_REPO_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-1.5 font-medium text-[var(--ink)] hover:bg-[var(--surface)]"
            >
              <span>{t("secureAuthLabel")}</span>
              <ArrowUpRight className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span className="sr-only">{tNav("opensNewTab")}</span>
            </a>
          </div>
        </section>

        {/* Verified Milestones — Open Hairline List */}
        <section className="space-y-4 border-t border-[var(--line)] pt-10">
          <h2 className="font-display text-xl font-bold text-[var(--ink)]">
            {t("milestonesHeading")}
          </h2>
          <ol className="border-t border-[var(--line)] divide-y divide-[var(--line)]">
            {milestones.map((item) => (
              <li key={item.index} className="py-4 flex items-start gap-3.5">
                <span className="font-mono-data text-xs font-medium text-[var(--accent-ink)] shrink-0 pt-0.5">
                  {item.index}
                </span>
                <div className="min-w-0 space-y-1">
                  <h3 className="font-display text-sm sm:text-base font-bold text-[var(--ink)]">
                    {item.title}
                  </h3>
                  <p className="text-sm text-[var(--muted)] leading-[1.65]">{item.detail}</p>
                </div>
              </li>
            ))}
          </ol>
        </section>

        {/* Honest ASVS 5.0 L2 + L3 Scope Statement */}
        <section className="space-y-4 border-t border-[var(--line)] pt-10">
          <h2 className="font-display text-xl font-bold text-[var(--ink)]">{t("scopeHeading")}</h2>
          <p className="text-sm text-[var(--muted)] leading-[1.65]">{t("scopeIntro")}</p>

          <div className="space-y-4 pt-1">
            <div className="rounded-[4px] bg-[var(--surface)] p-5 space-y-3 border-l-2 border-[var(--status-verified)]">
              <h3 className="font-display text-sm font-bold text-[var(--status-verified)]">
                {t("scopeInCodeHeading")}
              </h3>
              <ul className="space-y-2.5 text-sm text-[var(--ink)] leading-[1.65]">
                {inCodePoints.map((point) => (
                  <li key={point} className="flex items-start gap-2.5">
                    <CheckCircle2
                      className="h-4 w-4 shrink-0 mt-1 text-[var(--status-verified)]"
                      aria-hidden="true"
                    />
                    <span className="min-w-0">{point}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="rounded-[4px] bg-[var(--paper-2)] p-5 space-y-3 border-l-2 border-[var(--line-strong)]">
              <h3 className="font-display text-sm font-bold text-[var(--ink)]">
                {t("scopeOutOfBandHeading")}
              </h3>
              <ul className="space-y-2.5 text-sm text-[var(--muted)] leading-[1.65]">
                {outOfBandPoints.map((point) => (
                  <li key={point} className="flex items-start gap-2.5">
                    <ShieldAlert
                      className="h-4 w-4 shrink-0 mt-1 text-[var(--muted)]"
                      aria-hidden="true"
                    />
                    <span className="min-w-0">{point}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </section>

        {/* Core Stack & Open-Source Licenses */}
        <section className="space-y-4 border-t border-[var(--line)] pt-10">
          <h2 className="font-display text-xl font-bold text-[var(--ink)]">{t("stackHeading")}</h2>
          <section
            aria-label={t("stackScrollRegionLabel")}
            // biome-ignore lint/a11y/noNoninteractiveTabindex: WCAG 2.1.1 keyboard scrolling for horizontal data table on narrow viewports
            tabIndex={0}
            className="border-y border-[var(--line-strong)] overflow-x-auto focus-visible:outline-2 focus-visible:outline-[var(--accent)]"
          >
            <table className="w-full min-w-[460px] border-collapse text-left text-sm">
              <caption className="sr-only">{t("stackHeading")}</caption>
              <thead>
                <tr className="border-b border-[var(--line)] bg-[var(--surface)] text-xs font-semibold text-[var(--muted)]">
                  <th scope="col" className="px-3.5 py-2.5">
                    {t("stackColPackage")}
                  </th>
                  <th scope="col" className="px-3.5 py-2.5">
                    {t("stackColRole")}
                  </th>
                  <th scope="col" className="px-3.5 py-2.5 text-right">
                    {t("stackColLicense")}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--line)]">
                {STACK_LICENSE_SPECS.map((row) => (
                  <tr key={row.pkg} className="align-top hover:bg-[var(--surface)]">
                    <td className="px-3.5 py-2.5 font-mono-data text-xs font-medium text-[var(--ink)] whitespace-nowrap">
                      {row.pkg}
                    </td>
                    <td className="px-3.5 py-2.5 text-xs text-[var(--muted)] leading-[1.65]">
                      {t(row.roleKey)}
                    </td>
                    <td className="px-3.5 py-2.5 text-right font-mono-data text-xs text-[var(--ink)] whitespace-nowrap">
                      {row.license}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        </section>

        {/* RFC 9116 Security Policy */}
        <section className="space-y-3 border-t border-[var(--line)] pt-10">
          <h2 className="font-display text-xl font-bold text-[var(--ink)]">
            {t("securityPolicyHeading")}
          </h2>
          <p className="text-sm text-[var(--muted)] leading-[1.65]">{t("securityPolicyBody")}</p>
          <div className="pt-1 flex flex-wrap items-center gap-4">
            <a
              href="/.well-known/security.txt"
              className="inline-flex max-w-full items-center gap-1.5 rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3.5 py-2 font-mono-data text-xs font-medium text-[var(--ink)] hover:bg-[var(--surface)]"
            >
              <span className="min-w-0 [overflow-wrap:anywhere]">{t("securityPolicyLink")}</span>
              <ArrowRight className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            </a>
            <a
              href={`/${resolvedLocale}`}
              className="inline-flex items-center gap-1.5 text-sm font-medium text-[var(--accent-ink)] hover:underline underline-offset-4"
            >
              <ArrowLeft className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{t("backLanding")}</span>
            </a>
          </div>
        </section>
      </article>
    </PublicShell>
  );
}
