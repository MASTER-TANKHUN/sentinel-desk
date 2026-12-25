import type { Metadata } from "next";
import { Archivo, IBM_Plex_Mono, IBM_Plex_Sans_Thai, Manrope } from "next/font/google";
import { cookies, headers } from "next/headers";
import { notFound } from "next/navigation";
import { hasLocale } from "next-intl";
import { getTranslations, setRequestLocale } from "next-intl/server";
import type { ReactNode } from "react";
import { routing } from "@/i18n/routing";
import { getCanonicalSiteOrigin } from "@/lib/seo";

const fontDisplay = Archivo({
  subsets: ["latin"],
  variable: "--font-display",
  display: "swap",
});

const fontSans = Manrope({
  subsets: ["latin"],
  variable: "--font-sans",
  display: "swap",
});

const fontThai = IBM_Plex_Sans_Thai({
  subsets: ["thai", "latin"],
  weight: ["400", "500", "600", "700"],
  variable: "--font-thai",
  display: "swap",
  preload: false,
});

const fontMono = IBM_Plex_Mono({
  subsets: ["latin"],
  weight: ["400", "500"],
  variable: "--font-mono",
  display: "swap",
  preload: false,
});

export async function generateMetadata({
  params,
}: {
  params: Promise<{ locale: string }>;
}): Promise<Metadata> {
  const { locale } = await params;
  const resolvedLocale = hasLocale(routing.locales, locale) ? locale : routing.defaultLocale;
  const t = await getTranslations({ locale: resolvedLocale, namespace: "meta" });

  return {
    metadataBase: new URL(getCanonicalSiteOrigin()),
    title: {
      default: t("title"),
      template: "%s | SentinelDesk",
    },
    description: t("description"),
  };
}

export default async function LocaleLayout({
  children,
  params,
}: {
  children: ReactNode;
  params: Promise<{ locale: string }>;
}) {
  // Reading request headers opts locale pages into per-request CSP nonce propagation (ADR-01).
  // Reading the allowlisted `sd_theme` cookie prevents dark/light FOUC without inline scripts.
  const [reqHeaders, cookieStore, { locale }] = await Promise.all([headers(), cookies(), params]);
  void reqHeaders.get("x-nonce");

  if (!hasLocale(routing.locales, locale)) {
    notFound();
  }

  setRequestLocale(locale);

  const rawTheme = cookieStore.get("sd_theme")?.value;
  const themeAttr = rawTheme === "light" || rawTheme === "dark" ? rawTheme : undefined;

  const fontVars =
    locale === "th"
      ? `${fontDisplay.variable} ${fontSans.variable} ${fontThai.variable} ${fontMono.variable}`
      : `${fontDisplay.variable} ${fontSans.variable} ${fontMono.variable}`;

  return (
    <html lang={locale} data-theme={themeAttr} className={fontVars}>
      <body className="min-h-screen bg-[var(--paper)] text-[var(--ink)]">{children}</body>
    </html>
  );
}
