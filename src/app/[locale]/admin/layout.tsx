import { ShieldAlert, ShieldCheck } from "lucide-react";
import { cookies } from "next/headers";
import Link from "next/link";
import { getTranslations } from "next-intl/server";
import { type ReactNode, Suspense } from "react";
import { AppSessionBar } from "@/components/auth/AppSessionBar";
import { WorkspaceLocaleSwitch } from "@/components/domain/WorkspaceLocaleSwitch";
import { WorkspaceNav, type WorkspaceNavItem } from "@/components/domain/WorkspaceNav";
import { ThemeToggle } from "@/components/public/ThemeToggle";
import { resolveAdminPageSession } from "@/server/admin/guard";

export default async function AdminLayout({
  children,
  params,
}: {
  children: ReactNode;
  params: Promise<{ locale: string }>;
}) {
  const { locale: rawLocale } = await params;
  const fallback = `/${rawLocale === "th" ? "th" : "en"}/admin`;
  const outcome = await resolveAdminPageSession(rawLocale, fallback);
  const { locale } = outcome;
  const otherLocale = locale === "th" ? "en" : "th";

  const [tAdmin, tShell, tNav, cookieStore] = await Promise.all([
    getTranslations({ locale, namespace: "admin" }),
    getTranslations({ locale, namespace: "appShell" }),
    getTranslations({ locale, namespace: "publicNav" }),
    cookies(),
  ]);
  const rawTheme = cookieStore.get("sd_theme")?.value;
  const initialTheme = rawTheme === "light" || rawTheme === "dark" ? rawTheme : null;

  if (!outcome.allowed) {
    return (
      <div className="min-h-screen bg-[var(--paper)] text-[var(--ink)] flex items-center justify-center p-6">
        <main
          id="main"
          className="w-full max-w-md rounded-[6px] border border-[var(--sev-critical)] bg-[var(--surface)] p-6 space-y-4"
        >
          <div className="flex items-center gap-2 text-[var(--sev-critical)]">
            <ShieldAlert className="h-5 w-5 shrink-0" aria-hidden="true" />
            <h1 className="font-display text-lg font-bold">{tAdmin("forbiddenTitle")}</h1>
          </div>
          <p className="text-sm text-[var(--muted)] leading-[1.65]">
            {outcome.reason === "ADMIN_IP_NOT_ALLOWED"
              ? tAdmin("ipDeniedBody")
              : tAdmin("forbiddenBody")}
          </p>
          <Link
            href={`/${locale}/app`}
            className="btn-press inline-flex items-center justify-center rounded-[4px] bg-[var(--accent-fill)] px-4 py-2 text-xs font-semibold text-[var(--accent-contrast)]"
          >
            {tAdmin("backWorkspace")}
          </Link>
        </main>
      </div>
    );
  }

  const { session } = outcome;
  const navItems: WorkspaceNavItem[] = [
    { href: `/${locale}/admin`, label: tAdmin("navUsers"), icon: "admin", exact: true },
    { href: `/${locale}/admin/audit`, label: tAdmin("navAudit"), icon: "audit" },
    { href: `/${locale}/app`, label: tAdmin("backWorkspace"), icon: "dashboard", exact: true },
  ];

  return (
    <div className="min-h-screen bg-[var(--paper)] text-[var(--ink)] flex flex-col">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-[4px] focus:bg-[var(--accent-fill)] focus:px-3 focus:py-2 focus:text-xs focus:font-semibold focus:text-[var(--accent-contrast)]"
      >
        {tShell("skipToMain")}
      </a>

      <header className="border-b border-[var(--line-strong)] bg-[var(--surface)]">
        <div className="mx-auto max-w-7xl px-4 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <Link
              href={`/${locale}/admin`}
              className="inline-flex shrink-0 items-center gap-2 font-display text-base font-bold text-[var(--ink)]"
            >
              <ShieldCheck className="h-5 w-5 shrink-0 text-[var(--accent)]" aria-hidden="true" />
              <span>SentinelDesk</span>
            </Link>
            <span className="rounded-[4px] border border-[var(--accent)] bg-[var(--paper-2)] px-2 py-0.5 text-xs font-semibold text-[var(--accent-ink)]">
              {tAdmin("shellTitle")}
            </span>
            <span className="min-w-0 text-xs text-[var(--muted)] border-l border-[var(--line)] pl-3 truncate max-w-[240px]">
              {session.email}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <ThemeToggle
              initialTheme={initialTheme}
              switchToDarkLabel={tNav("themeSwitchToDark")}
              switchToLightLabel={tNav("themeSwitchToLight")}
            />
            <Suspense
              fallback={
                <Link
                  href={`/${otherLocale}/admin`}
                  className="shrink-0 rounded-[4px] border border-[var(--line)] bg-[var(--paper-2)] px-2.5 py-1 text-xs font-medium text-[var(--ink)]"
                >
                  {tShell("switchLocale")}
                </Link>
              }
            >
              <WorkspaceLocaleSwitch locale={locale} label={tShell("switchLocale")} />
            </Suspense>
            <AppSessionBar
              locale={locale}
              copy={{
                refreshSession: tShell("refreshSession"),
                refreshOk: tShell("refreshOk"),
                refreshFail: tShell("refreshFail"),
                signOut: tShell("signOut"),
                signOutFail: tShell("signOutFail"),
              }}
            />
          </div>
        </div>
      </header>

      <div className="mx-auto w-full max-w-7xl flex-1 grid grid-cols-1 md:grid-cols-[232px_minmax(0,1fr)]">
        <aside className="border-b md:border-b-0 md:border-r border-[var(--line)] bg-[var(--surface)] p-3">
          <WorkspaceNav ariaLabel={tAdmin("navAria")} items={navItems} />
          <div className="mt-6 hidden md:block border-t border-[var(--line)] pt-4 text-xs text-[var(--muted)]">
            <p className="font-medium text-[var(--ink)]">{tAdmin("roleBadge")}</p>
          </div>
        </aside>

        <main id="main" className="min-w-0 p-4 sm:p-6 lg:p-8">
          {children}
        </main>
      </div>
    </div>
  );
}
