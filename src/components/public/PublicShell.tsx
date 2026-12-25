import { ArrowUpRight, ShieldCheck } from "lucide-react";
import { getTranslations } from "next-intl/server";
import type { ReactNode } from "react";
import { CREATOR_GITHUB_URL, CREATOR_HANDLE } from "@/lib/seo";

interface PublicShellProps {
  locale: "en" | "th";
  activeRoute: "" | "/credits";
  children: ReactNode;
}

/**
 * Pure React Server Component shell for Public SEO routes (`/[locale]`, `/[locale]/credits`).
 * Enforces ADR-01 cross-boundary full-document `<a>` navigation into `/auth/*` so browsers
 * always receive fresh route-zone Content-Security-Policy headers.
 */
export async function PublicShell({ locale, activeRoute, children }: PublicShellProps) {
  const t = await getTranslations({ locale, namespace: "publicNav" });
  const altLocale: "en" | "th" = locale === "en" ? "th" : "en";
  const switchHref = `/${altLocale}${activeRoute}`;
  const isHome = activeRoute === "";
  const isCredits = activeRoute === "/credits";

  return (
    <div className="min-h-screen bg-[var(--paper)] text-[var(--ink)] flex flex-col">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:rounded-[4px] focus:bg-[var(--accent-fill)] focus:px-3 focus:py-2 focus:text-sm focus:font-semibold focus:text-[var(--accent-contrast)]"
      >
        {t("skipToMain")}
      </a>

      <header className="border-b border-[var(--line-strong)] bg-[var(--surface)]">
        <div className="mx-auto max-w-[var(--max-width)] px-4 sm:px-6 py-3.5 flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
          <div className="flex flex-wrap items-center gap-x-6 gap-y-2 min-w-0">
            <a
              href={`/${locale}`}
              className="inline-flex shrink-0 items-center gap-2.5 text-[var(--ink)] hover:text-[var(--accent-ink)]"
            >
              <span
                className="inline-block h-3.5 w-3.5 shrink-0 bg-[var(--accent)]"
                aria-hidden="true"
              />
              <span className="font-display text-base font-bold">SentinelDesk</span>
            </a>

            <nav
              aria-label={t("navAria")}
              className="flex flex-wrap items-center gap-x-4 gap-y-1.5"
            >
              <a
                href={`/${locale}`}
                aria-current={isHome ? "page" : undefined}
                className={`inline-flex items-center py-1.5 text-sm font-medium ${
                  isHome
                    ? "text-[var(--ink)] underline decoration-[var(--accent)] decoration-2 underline-offset-4"
                    : "text-[var(--muted)] hover:text-[var(--ink)]"
                }`}
              >
                {t("overview")}
              </a>
              <a
                href={`/${locale}/credits`}
                aria-current={isCredits ? "page" : undefined}
                className={`inline-flex items-center py-1.5 text-sm font-medium ${
                  isCredits
                    ? "text-[var(--ink)] underline decoration-[var(--accent)] decoration-2 underline-offset-4"
                    : "text-[var(--muted)] hover:text-[var(--ink)]"
                }`}
              >
                {t("credits")}
              </a>
              <a
                href="/.well-known/security.txt"
                className="inline-flex items-center py-1.5 font-mono-data text-xs text-[var(--muted)] hover:text-[var(--ink)]"
              >
                {t("securityTxt")}
              </a>
            </nav>
          </div>

          <div className="flex flex-wrap items-center gap-2 sm:gap-2.5 min-w-0 max-w-full">
            <a
              href={switchHref}
              hrefLang={altLocale}
              lang={altLocale}
              title={t("switchLocaleAria")}
              className="inline-flex items-center rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-2.5 py-1.5 text-xs font-medium text-[var(--ink)] hover:bg-[var(--paper-2)]"
            >
              {t("switchLocale")}
            </a>
            {/* ADR-01: Full document <a> navigation across Public -> Auth CSP boundary */}
            <a
              href={`/${locale}/auth/login`}
              className="inline-flex items-center rounded-[4px] border border-[var(--line-strong)] bg-[var(--surface)] px-3 py-1.5 text-xs sm:text-sm font-medium text-[var(--ink)] hover:bg-[var(--paper-2)]"
            >
              {t("signIn")}
            </a>
            <a
              href={`/${locale}/auth/signup`}
              className="btn-press inline-flex items-center rounded-[4px] bg-[var(--accent-fill)] px-3 py-1.5 text-xs sm:text-sm font-semibold text-[var(--accent-contrast)] hover:opacity-95"
            >
              {t("createAccount")}
            </a>
          </div>
        </div>
      </header>

      <main id="main" tabIndex={-1} className="flex-1 focus:outline-none">
        {children}
      </main>

      <footer className="border-t border-[var(--line-strong)] bg-[var(--surface)]">
        <div className="mx-auto max-w-[var(--max-width)] px-4 sm:px-6 py-8 flex flex-col gap-5 sm:flex-row sm:items-end sm:justify-between">
          <div className="min-w-0 max-w-xl space-y-2">
            <div className="inline-flex items-center gap-2 text-xs font-medium text-[var(--accent-ink)]">
              <ShieldCheck className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span className="font-mono-data [overflow-wrap:anywhere]">{t("footerBaseline")}</span>
            </div>
            <p className="text-sm text-[var(--muted)]">{t("footerLead")}</p>
            <p className="text-xs text-[var(--muted)]">
              {t("footerCreatorPrefix")}{" "}
              <a
                href={CREATOR_GITHUB_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-0.5 py-1 font-semibold text-[var(--ink)] underline decoration-[var(--line-strong)] underline-offset-2 hover:text-[var(--accent-ink)]"
              >
                <span>{CREATOR_HANDLE}</span>
                <ArrowUpRight className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span className="sr-only">{t("opensNewTab")}</span>
              </a>
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5 text-xs font-medium text-[var(--muted)]">
            <a
              href={`/${locale}`}
              className="inline-flex items-center py-1.5 hover:text-[var(--ink)]"
            >
              {t("overview")}
            </a>
            <a
              href={`/${locale}/credits`}
              className="inline-flex items-center py-1.5 hover:text-[var(--ink)]"
            >
              {t("credits")}
            </a>
            <a
              href="/.well-known/security.txt"
              className="inline-flex items-center py-1.5 font-mono-data hover:text-[var(--ink)]"
            >
              {t("securityTxt")}
            </a>
            <a
              href={`/${locale}/auth/login`}
              className="inline-flex items-center py-1.5 hover:text-[var(--ink)]"
            >
              {t("signIn")}
            </a>
            <a
              href={`/${locale}/auth/signup`}
              className="inline-flex items-center py-1.5 hover:text-[var(--ink)]"
            >
              {t("createAccount")}
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}
