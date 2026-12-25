import { ArrowLeft } from "lucide-react";
import { cookies } from "next/headers";
import { getTranslations } from "next-intl/server";
import type { ReactNode } from "react";
import { ThemeToggle } from "@/components/public/ThemeToggle";

export default async function AuthLayout({
  children,
  params,
}: {
  children: ReactNode;
  params: Promise<{ locale: string }>;
}) {
  const { locale: rawLocale } = await params;
  const locale: "en" | "th" = rawLocale === "th" ? "th" : "en";
  const [tAuth, tNav, cookieStore] = await Promise.all([
    getTranslations({ locale, namespace: "auth" }),
    getTranslations({ locale, namespace: "publicNav" }),
    cookies(),
  ]);
  const rawTheme = cookieStore.get("sd_theme")?.value;
  const initialTheme = rawTheme === "light" || rawTheme === "dark" ? rawTheme : null;

  return (
    <div className="min-h-screen bg-[var(--paper)] text-[var(--ink)] flex flex-col">
      <header className="border-b border-[var(--line)] bg-[var(--surface)]">
        <div className="mx-auto max-w-5xl px-4 py-3 flex items-center justify-between gap-4">
          {/* Full document <a> navigation across Public <-> Auth CSP boundary (ADR-01) */}
          <a
            href={`/${locale}`}
            className="inline-flex items-center gap-2 text-sm font-medium text-[var(--muted)] hover:text-[var(--ink)]"
          >
            <ArrowLeft className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{tAuth("backHome")}</span>
          </a>
          <div className="flex items-center gap-2.5">
            <span className="font-display text-sm font-bold tracking-tight">SentinelDesk</span>
            <ThemeToggle
              initialTheme={initialTheme}
              switchToDarkLabel={tNav("themeSwitchToDark")}
              switchToLightLabel={tNav("themeSwitchToLight")}
            />
          </div>
        </div>
      </header>
      {children}
    </div>
  );
}
