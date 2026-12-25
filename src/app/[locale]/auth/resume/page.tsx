import { getTranslations } from "next-intl/server";
import { AuthShell } from "@/components/auth/AuthShell";
import { ResumeSession } from "@/components/auth/ResumeSession";
import { sanitizeRedirectPath } from "@/server/security/redirect";

export default async function ResumeSessionPage({
  params,
  searchParams,
}: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<{ next?: string }>;
}) {
  const [{ locale: rawLocale }, query] = await Promise.all([params, searchParams]);
  const locale = rawLocale === "th" ? "th" : "en";
  const t = await getTranslations({ locale, namespace: "auth" });

  const fallback = `/${locale}/app`;
  const safeNext = query.next ? sanitizeRedirectPath(query.next, fallback) : fallback;

  return (
    <AuthShell
      locale={locale}
      currentPath="/auth/resume"
      nextPath={safeNext}
      title={t("resume.title")}
      subtitle={t("resume.subtitle")}
      backHomeLabel={t("backHome")}
      switchLocaleLabel={t("switchLocale")}
      securityNotice={t("securityNotice")}
    >
      <ResumeSession
        locale={locale}
        nextPath={safeNext}
        copy={{
          status: t("resume.status"),
          fallbackLink: t("resume.fallbackLink"),
        }}
      />
    </AuthShell>
  );
}
