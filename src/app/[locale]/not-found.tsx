import { getLocale, getTranslations } from "next-intl/server";

export default async function LocaleNotFound() {
  const rawLocale = await getLocale();
  const locale = rawLocale === "th" ? "th" : "en";
  const t = await getTranslations({ locale, namespace: "notFound" });

  return (
    <main className="mx-auto flex min-h-screen max-w-[var(--measure)] flex-col justify-center px-6 py-16">
      <p className="font-mono-data text-xs text-[var(--muted)]">HTTP 404</p>
      <h1 className="font-display mt-3 text-3xl font-bold text-[var(--ink)]">{t("pageTitle")}</h1>
      <p className="mt-3 text-sm text-[var(--muted)] leading-[1.65]">{t("pageBody")}</p>
      <div className="mt-6">
        <a
          href={`/${locale}`}
          className="btn-press inline-flex items-center rounded-[4px] bg-[var(--accent-fill)] px-4 py-2 text-sm font-medium text-[var(--accent-contrast)]"
        >
          {t("backHome")}
        </a>
      </div>
    </main>
  );
}
