import Link from "next/link";
import { getLocale, getTranslations } from "next-intl/server";

export default async function WorkspaceNotFound() {
  const rawLocale = await getLocale();
  const locale = rawLocale === "th" ? "th" : "en";
  const t = await getTranslations({ locale, namespace: "notFound" });

  return (
    <section className="mx-auto max-w-lg rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-6 space-y-4">
      <p className="font-mono-data text-xs text-[var(--muted)]">HTTP 404</p>
      <h1 className="font-display text-2xl font-bold text-[var(--ink)]">{t("workspaceTitle")}</h1>
      <p className="text-sm text-[var(--muted)] leading-[1.65]">{t("workspaceBody")}</p>
      <div className="pt-1">
        <Link
          href={`/${locale}/app`}
          className="btn-press inline-flex items-center rounded-[4px] bg-[var(--accent-fill)] px-4 py-2 text-xs font-semibold text-[var(--accent-contrast)]"
        >
          {t("backDashboard")}
        </Link>
      </div>
    </section>
  );
}
