import { getTranslations, setRequestLocale } from "next-intl/server";

export default async function HomePage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  setRequestLocale(locale);
  const [t, brand] = await Promise.all([getTranslations("phase0"), getTranslations("brand")]);

  return (
    <main id="main" className="mx-auto max-w-[var(--max-width)] px-6 py-16">
      <p className="font-mono-data text-xs text-[var(--muted)]">{t("status")}</p>
      <h1 className="font-display mt-3 text-4xl font-bold text-[var(--ink)]">{brand("name")}</h1>
      <p className="mt-4 max-w-[var(--measure)] text-base text-[var(--muted)]">
        {t("description")}
      </p>
    </main>
  );
}
