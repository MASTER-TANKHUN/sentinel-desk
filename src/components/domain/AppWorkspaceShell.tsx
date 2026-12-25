import { ShieldCheck } from "lucide-react";
import Link from "next/link";
import { type ReactNode, Suspense } from "react";
import { AppSessionBar } from "@/components/auth/AppSessionBar";
import { ThemeToggle } from "@/components/public/ThemeToggle";
import type { VerifiedSession } from "@/server/auth/session";
import { WorkspaceLocaleSwitch } from "./WorkspaceLocaleSwitch";
import { WorkspaceNav, type WorkspaceNavItem } from "./WorkspaceNav";

export interface AppShellCopy {
  skipToMain: string;
  navAria: string;
  navDashboard: string;
  navAssets: string;
  navFindings: string;
  navRemediations: string;
  navChecklists: string;
  navTokens: string;
  navProfile: string;
  navSettings: string;
  navAdmin: string;
  switchLocale: string;
  roleLabel: string;
  refreshSession: string;
  refreshOk: string;
  refreshFail: string;
  signOut: string;
  signOutFail: string;
  themeSwitchToDark: string;
  themeSwitchToLight: string;
}

export function AppWorkspaceShell({
  locale,
  session,
  initialTheme,
  copy,
  children,
}: {
  locale: "en" | "th";
  session: VerifiedSession;
  initialTheme: "light" | "dark" | null;
  copy: AppShellCopy;
  children: ReactNode;
}) {
  const otherLocale = locale === "th" ? "en" : "th";
  const navItems: WorkspaceNavItem[] = [
    { href: `/${locale}/app`, label: copy.navDashboard, icon: "dashboard", exact: true },
    { href: `/${locale}/app/assets`, label: copy.navAssets, icon: "assets" },
    { href: `/${locale}/app/findings`, label: copy.navFindings, icon: "findings" },
    { href: `/${locale}/app/remediations`, label: copy.navRemediations, icon: "remediations" },
    { href: `/${locale}/app/checklists`, label: copy.navChecklists, icon: "checklists" },
    { href: `/${locale}/app/tokens`, label: copy.navTokens, icon: "tokens" },
    { href: `/${locale}/app/profile`, label: copy.navProfile, icon: "profile" },
    { href: `/${locale}/app/settings`, label: copy.navSettings, icon: "settings" },
  ];
  if (session.role === "admin") {
    navItems.push({ href: `/${locale}/admin`, label: copy.navAdmin, icon: "admin" });
  }

  return (
    <div className="min-h-screen bg-[var(--paper)] text-[var(--ink)] flex flex-col">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-[4px] focus:bg-[var(--accent-fill)] focus:px-3 focus:py-2 focus:text-xs focus:font-semibold focus:text-[var(--accent-contrast)]"
      >
        {copy.skipToMain}
      </a>

      <header className="border-b border-[var(--line-strong)] bg-[var(--surface)]">
        <div className="mx-auto max-w-7xl px-4 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <Link
              href={`/${locale}/app`}
              className="inline-flex shrink-0 items-center gap-2 font-display text-base font-bold text-[var(--ink)]"
            >
              <ShieldCheck className="h-5 w-5 shrink-0 text-[var(--accent)]" aria-hidden="true" />
              <span>SentinelDesk</span>
            </Link>
            <span className="min-w-0 text-xs text-[var(--muted)] border-l border-[var(--line)] pl-3 truncate max-w-[260px]">
              {session.email}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <ThemeToggle
              initialTheme={initialTheme}
              switchToDarkLabel={copy.themeSwitchToDark}
              switchToLightLabel={copy.themeSwitchToLight}
            />
            <Suspense
              fallback={
                <Link
                  href={`/${otherLocale}/app`}
                  className="shrink-0 rounded-[4px] border border-[var(--line)] bg-[var(--paper-2)] px-2.5 py-1 text-xs font-medium text-[var(--ink)] hover:border-[var(--line-strong)]"
                >
                  {copy.switchLocale}
                </Link>
              }
            >
              <WorkspaceLocaleSwitch locale={locale} label={copy.switchLocale} />
            </Suspense>
            <AppSessionBar
              locale={locale}
              copy={{
                refreshSession: copy.refreshSession,
                refreshOk: copy.refreshOk,
                refreshFail: copy.refreshFail,
                signOut: copy.signOut,
                signOutFail: copy.signOutFail,
              }}
            />
          </div>
        </div>
      </header>

      <div className="mx-auto w-full max-w-7xl flex-1 grid grid-cols-1 md:grid-cols-[224px_minmax(0,1fr)]">
        <aside className="border-b md:border-b-0 md:border-r border-[var(--line)] bg-[var(--surface)] p-3">
          <WorkspaceNav ariaLabel={copy.navAria} items={navItems} />

          <div className="mt-6 hidden md:block border-t border-[var(--line)] pt-4 text-xs text-[var(--muted)]">
            <p className="font-medium text-[var(--ink)]">{copy.roleLabel}</p>
          </div>
        </aside>

        <main id="main" className="min-w-0 p-4 sm:p-6 lg:p-8">
          {children}
        </main>
      </div>
    </div>
  );
}
