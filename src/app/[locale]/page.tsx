import { ArrowRight, ChevronDown, Lock, Terminal } from "lucide-react";
import type { Metadata } from "next";
import { headers } from "next/headers";
import { hasLocale } from "next-intl";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { SeverityBadge, StatusBadge } from "@/components/domain/SeverityBadge";
import { ATTACK_TRACE_SPECS, DEMO_FINDINGS_FIXTURES } from "@/components/public/demo-fixtures";
import { PublicShell } from "@/components/public/PublicShell";
import { routing } from "@/i18n/routing";
import { buildLandingJsonLd, buildPublicMetadata, serializeJsonLd } from "@/lib/seo";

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
  const t = await getTranslations({ locale: resolvedLocale, namespace: "landing" });

  return buildPublicMetadata({
    locale: resolvedLocale,
    routePath: "",
    title: t("metaTitle"),
    description: t("metaDescription"),
    useAbsoluteTitle: true,
  });
}

export default async function HomePage({ params }: { params: Promise<{ locale: string }> }) {
  const [reqHeaders, { locale }] = await Promise.all([headers(), params]);
  const resolvedLocale = resolveLocale(locale);
  const nonce = reqHeaders.get("x-nonce") ?? undefined;
  setRequestLocale(resolvedLocale);

  const [t, tWorkspace] = await Promise.all([
    getTranslations({ locale: resolvedLocale, namespace: "landing" }),
    getTranslations({ locale: resolvedLocale, namespace: "workspace" }),
  ]);

  const jsonLd = serializeJsonLd(buildLandingJsonLd(resolvedLocale));
  const isThai = resolvedLocale === "th";

  const specStrip = [
    { label: t("caliper1Label"), value: t("caliper1Value") },
    { label: t("caliper2Label"), value: t("caliper2Value") },
    { label: t("caliper3Label"), value: t("caliper3Value") },
    { label: t("caliper4Label"), value: t("caliper4Value") },
  ];

  const controlRows = [
    { index: "01", title: t("control1Title"), body: t("control1Body") },
    { index: "02", title: t("control2Title"), body: t("control2Body") },
    { index: "03", title: t("control3Title"), body: t("control3Body") },
    { index: "04", title: t("control4Title"), body: t("control4Body") },
    { index: "05", title: t("control5Title"), body: t("control5Body") },
    { index: "06", title: t("control6Title"), body: t("control6Body") },
  ];

  return (
    <PublicShell locale={resolvedLocale} activeRoute="">
      <script
        type="application/ld+json"
        nonce={nonce}
        // biome-ignore lint/security/noDangerouslySetInnerHtml: ASVS V1.2 JSON-LD escaped via serializeJsonLd() with per-request CSP nonce
        dangerouslySetInnerHTML={{ __html: jsonLd }}
      />

      {/* Crisp Monochrome Tech Hero — Open Canvas, Zero Serif Italics, Zero Box Clutter */}
      <section className="mx-auto max-w-[var(--max-width)] px-4 sm:px-6 pt-12 pb-10 sm:pt-20 sm:pb-14">
        <div className="max-w-3xl min-w-0">
          <div className="inline-flex items-center gap-2 text-xs font-medium text-[var(--accent-ink)]">
            <span
              className="inline-block h-2 w-2 shrink-0 rounded-full bg-[var(--accent)]"
              aria-hidden="true"
            />
            <span className={`font-mono-data ${isThai ? "" : "tracking-wider uppercase"}`}>
              {t("eyebrow")}
            </span>
          </div>

          <h1
            className={`font-display mt-4 text-3xl sm:text-5xl lg:text-[3.4rem] font-bold text-[var(--ink)] ${
              isThai ? "leading-[1.25]" : "leading-[1.08] tracking-[-0.03em]"
            }`}
          >
            {t("titlePrefix")}
            <span className="text-[var(--accent-ink)]">{t("titleAccent")}</span>
            {t("titleSuffix")}
          </h1>

          <p className="mt-5 max-w-[60ch] text-base sm:text-lg text-[var(--muted)] leading-[1.65]">
            {t("lead")}
          </p>

          <div className="mt-8 flex flex-wrap items-center gap-3">
            {/* ADR-01: Full-document cross-boundary links to /auth/* */}
            <a
              href={`/${resolvedLocale}/auth/signup`}
              className="btn-press inline-flex items-center gap-2 rounded-[4px] bg-[var(--accent-fill)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-contrast)] hover:opacity-90"
            >
              <span>{t("primaryCta")}</span>
              <ArrowRight className="h-4 w-4 shrink-0" aria-hidden="true" />
            </a>
            <a
              href={`/${resolvedLocale}/auth/login`}
              className="btn-press inline-flex items-center gap-2 rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-4 py-2.5 text-sm font-semibold text-[var(--ink)] hover:bg-[var(--surface)]"
            >
              <span>{t("secondaryCta")}</span>
            </a>
            <a
              href={`/${resolvedLocale}/credits`}
              className="inline-flex items-center gap-1.5 px-1 py-2 text-sm font-medium text-[var(--accent-ink)] hover:underline underline-offset-4"
            >
              <span>{t("creditsLink")}</span>
              <ArrowRight className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            </a>
          </div>
        </div>

        {/* Open Horizontal Hairline Spec Strip (replaces boxed card) */}
        <dl className="mt-12 sm:mt-16 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 border-y border-[var(--line)] divide-y sm:divide-y-0 lg:divide-x divide-[var(--line)]">
          {specStrip.map((item) => (
            <div
              key={item.label}
              className="min-w-0 py-4 sm:py-5 lg:px-5 lg:first:pl-0 lg:last:pr-0"
            >
              <dt className="text-xs font-medium text-[var(--muted)]">{item.label}</dt>
              <dd className="mt-1.5 font-mono-data text-xs sm:text-[13px] font-medium text-[var(--ink)] [overflow-wrap:anywhere]">
                {item.value}
              </dd>
            </div>
          ))}
        </dl>
      </section>

      {/* Section 2: GitHub-Security-Style Static Demo Findings Workbench (0 DB reads) */}
      <section className="mx-auto max-w-[var(--max-width)] px-4 sm:px-6 py-12 sm:py-16">
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
          <div className="min-w-0 max-w-2xl">
            <p
              className={`font-mono-data text-xs font-medium text-[var(--muted)] ${
                isThai ? "" : "tracking-wider uppercase"
              }`}
            >
              {t("demoEyebrow")}
            </p>
            <h2 className="font-display mt-2 text-2xl sm:text-3xl font-bold text-[var(--ink)]">
              {t("demoHeading")}
            </h2>
            <p className="mt-2 text-sm text-[var(--muted)] leading-[1.65]">{t("demoSubtitle")}</p>
          </div>
          <span className="inline-flex min-w-0 max-w-full items-center gap-1.5 self-start md:self-end rounded-[4px] border border-[var(--line-strong)] bg-[var(--surface)] px-2.5 py-1 font-mono-data text-xs font-medium text-[var(--ink)]">
            <span className="min-w-0 [overflow-wrap:anywhere]">{t("demoFixtureBadge")}</span>
          </span>
        </div>

        <section
          aria-label={t("demoScrollRegionLabel")}
          // biome-ignore lint/a11y/noNoninteractiveTabindex: WCAG 2.1.1 keyboard scrolling for horizontal data table on narrow viewports
          tabIndex={0}
          className="mt-6 border-y border-[var(--line-strong)] overflow-x-auto focus-visible:outline-2 focus-visible:outline-[var(--accent)]"
        >
          <table className="w-full min-w-[720px] border-collapse text-left text-sm">
            <caption className="sr-only">{t("demoHeading")}</caption>
            <thead>
              <tr className="border-b border-[var(--line)] bg-[var(--surface)] text-xs font-semibold text-[var(--muted)]">
                <th scope="col" className="px-4 py-3">
                  {t("demoColCode")}
                </th>
                <th scope="col" className="px-4 py-3">
                  {t("demoColFinding")}
                </th>
                <th scope="col" className="px-4 py-3">
                  {t("demoColStride")}
                </th>
                <th scope="col" className="px-4 py-3">
                  {t("demoColSeverity")}
                </th>
                <th scope="col" className="px-4 py-3 text-right">
                  {t("demoColCvss")}
                </th>
                <th scope="col" className="px-4 py-3">
                  {t("demoColStatus")}
                </th>
                <th scope="col" className="px-4 py-3">
                  {t("demoColEvidence")}
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--line)] bg-[var(--paper)]">
              {DEMO_FINDINGS_FIXTURES.map((item) => (
                <tr key={item.code} className="align-top hover:bg-[var(--surface)]">
                  <td className="px-4 py-3.5 font-mono-data text-xs font-medium text-[var(--ink)] whitespace-nowrap">
                    {item.code}
                  </td>
                  <td className="px-4 py-3.5 min-w-[240px]">
                    <div className="font-medium text-[var(--ink)]">{t(item.titleKey)}</div>
                    <div className="mt-0.5 font-mono-data text-xs text-[var(--muted)] [overflow-wrap:anywhere]">
                      {t(item.assetKey)}
                    </div>
                  </td>
                  <td className="px-4 py-3.5 text-xs text-[var(--muted)] whitespace-nowrap">
                    {tWorkspace(`stride.${item.strideKey}`)}
                  </td>
                  <td className="px-4 py-3.5 whitespace-nowrap">
                    <SeverityBadge
                      severity={item.severity}
                      label={tWorkspace(`severity.${item.severity}`)}
                    />
                  </td>
                  <td className="px-4 py-3.5 text-right font-mono-data text-xs font-semibold text-[var(--ink)] whitespace-nowrap">
                    {item.cvss}
                  </td>
                  <td className="px-4 py-3.5 whitespace-nowrap">
                    <StatusBadge status={item.status} label={tWorkspace(`status.${item.status}`)} />
                  </td>
                  <td className="px-4 py-3.5 whitespace-nowrap">
                    {item.hasSealedEvidence ? (
                      <span className="inline-flex items-center gap-1 font-mono-data text-xs text-[var(--accent-ink)]">
                        <Lock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                        <span>{t("demoEvidenceSealed")}</span>
                      </span>
                    ) : (
                      <span className="font-mono-data text-xs text-[var(--muted)]">
                        {t("demoEvidencePending")}
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      </section>

      {/* Section 3: Open Hairline Defense-in-Depth Attack Trace Inspector (Zero-JS native <details>) */}
      <section className="mx-auto max-w-[var(--max-width)] px-4 sm:px-6 py-12 sm:py-16">
        <div className="max-w-2xl">
          <p
            className={`font-mono-data text-xs font-medium text-[var(--muted)] ${
              isThai ? "" : "tracking-wider uppercase"
            }`}
          >
            {t("traceEyebrow")}
          </p>
          <h2 className="font-display mt-2 text-2xl sm:text-3xl font-bold text-[var(--ink)]">
            {t("traceHeading")}
          </h2>
          <p className="mt-2 text-sm text-[var(--muted)] leading-[1.65]">{t("traceSubtitle")}</p>
        </div>

        <div className="mt-6 border-y border-[var(--line-strong)] divide-y divide-[var(--line)]">
          {ATTACK_TRACE_SPECS.map((trace, index) => (
            <details
              key={trace.id}
              name="attack-trace"
              open={index === 0}
              className="group"
              data-trace-id={trace.id}
            >
              <summary className="cursor-pointer list-none px-3 py-4 sm:px-4 flex items-center justify-between gap-3 hover:bg-[var(--surface)] focus-visible:outline-2 focus-visible:outline-[var(--accent)] [&::-webkit-details-marker]:hidden">
                <div className="min-w-0 flex flex-wrap items-center gap-x-3 gap-y-1.5">
                  <span className="font-mono-data text-xs font-medium text-[var(--accent-ink)] shrink-0">
                    {`TRACE-0${index + 1}`}
                  </span>
                  <span className="font-semibold text-sm sm:text-base text-[var(--ink)] [overflow-wrap:anywhere]">
                    {t(trace.titleKey)}
                  </span>
                  <span className="shrink-0 rounded-[4px] border border-[var(--line-strong)] bg-[var(--surface)] px-2 py-0.5 font-mono-data text-xs text-[var(--muted)]">
                    {t(trace.badgeKey)}
                  </span>
                </div>
                <ChevronDown
                  className="h-4 w-4 shrink-0 text-[var(--muted)] transition-transform duration-150 ease-[var(--ease-out)] group-open:rotate-180"
                  aria-hidden="true"
                />
              </summary>

              <div className="border-t border-[var(--line)] bg-[var(--surface)] px-4 py-5 sm:px-6">
                <dl className="grid grid-cols-1 md:grid-cols-2 gap-5 text-sm">
                  <div className="min-w-0 space-y-1">
                    <dt className="text-xs font-semibold text-[var(--muted)]">
                      {t("traceLabelVector")}
                    </dt>
                    <dd className="text-[var(--ink)] leading-[1.65]">{t(trace.vectorKey)}</dd>
                  </div>
                  <div className="min-w-0 space-y-1">
                    <dt className="text-xs font-semibold text-[var(--muted)]">
                      {t("traceLabelBoundary")}
                    </dt>
                    <dd className="font-medium text-[var(--ink)] leading-[1.65]">
                      {t(trace.boundaryKey)}
                    </dd>
                  </div>
                  <div className="min-w-0 md:col-span-2 space-y-1">
                    <dt className="text-xs font-semibold text-[var(--muted)]">
                      {t("traceLabelEnforcement")}
                    </dt>
                    <dd className="text-[var(--ink)] leading-[1.65]">{t(trace.enforcementKey)}</dd>
                  </div>
                  <div className="min-w-0 space-y-1">
                    <dt className="text-xs font-semibold text-[var(--muted)]">
                      {t("traceLabelOutcome")}
                    </dt>
                    <dd className="font-mono-data text-xs font-medium text-[var(--accent-ink)] [overflow-wrap:anywhere]">
                      {t(trace.outcomeKey)}
                    </dd>
                  </div>
                  <div className="min-w-0 space-y-1">
                    <dt className="text-xs font-semibold text-[var(--muted)]">
                      {t("traceLabelControl")}
                    </dt>
                    <dd className="flex min-w-0 items-start gap-1.5 font-mono-data text-xs text-[var(--ink)]">
                      <Terminal
                        className="h-3.5 w-3.5 shrink-0 mt-0.5 text-[var(--muted)]"
                        aria-hidden="true"
                      />
                      <span className="min-w-0 [overflow-wrap:anywhere]">
                        {trace.controlModule}
                      </span>
                    </dd>
                  </div>
                </dl>
              </div>
            </details>
          ))}
        </div>
      </section>

      {/* Section 4: Open 2-Column Structural Boundaries Specification (Zero 01-06 Bento Cards!) */}
      <section className="border-t border-[var(--line)]">
        <div className="mx-auto max-w-[var(--max-width)] px-4 sm:px-6 py-12 sm:py-20 grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-12 items-start">
          <div className="lg:col-span-4 min-w-0">
            <p
              className={`font-mono-data text-xs font-medium text-[var(--muted)] ${
                isThai ? "" : "tracking-wider uppercase"
              }`}
            >
              {t("controlsEyebrow")}
            </p>
            <h2 className="font-display mt-2 text-2xl sm:text-3xl font-bold text-[var(--ink)]">
              {t("controlsHeading")}
            </h2>
            <p className="mt-3 text-sm text-[var(--muted)] leading-[1.65]">
              {t("caliperSubheading")}
            </p>
          </div>

          <ol className="lg:col-span-8 min-w-0 border-t border-[var(--line-strong)] divide-y divide-[var(--line)]">
            {controlRows.map((row) => (
              <li
                key={row.index}
                className="py-5 grid grid-cols-1 sm:grid-cols-12 gap-2 sm:gap-6 items-baseline"
              >
                <div className="sm:col-span-5 min-w-0 flex items-baseline gap-3">
                  <span className="font-mono-data text-xs font-medium text-[var(--accent-ink)] shrink-0">
                    {row.index}
                  </span>
                  <h3 className="font-display text-base font-bold text-[var(--ink)]">
                    {row.title}
                  </h3>
                </div>
                <p className="sm:col-span-7 min-w-0 text-sm text-[var(--muted)] leading-[1.65]">
                  {row.body}
                </p>
              </li>
            ))}
          </ol>
        </div>
      </section>
    </PublicShell>
  );
}
