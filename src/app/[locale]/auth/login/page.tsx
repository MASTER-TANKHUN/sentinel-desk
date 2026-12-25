import { getTranslations } from "next-intl/server";
import { AuthShell } from "@/components/auth/AuthShell";
import { LoginForm } from "@/components/auth/LoginForm";
import { getAuthErrorMessages } from "@/lib/auth-messages";
import { sanitizeRedirectPath } from "@/server/security/redirect";

export default async function LoginPage({
  params,
  searchParams,
}: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<{ next?: string }>;
}) {
  const [{ locale: rawLocale }, query] = await Promise.all([params, searchParams]);
  const locale = rawLocale === "th" ? "th" : "en";
  const [t, errors] = await Promise.all([
    getTranslations({ locale, namespace: "auth" }),
    getAuthErrorMessages(locale),
  ]);

  const safeNext = query.next ? sanitizeRedirectPath(query.next, `/${locale}/app`) : undefined;

  return (
    <AuthShell
      locale={locale}
      currentPath="/auth/login"
      nextPath={safeNext}
      title={t("login.title")}
      subtitle={t("login.subtitle")}
      backHomeLabel={t("backHome")}
      switchLocaleLabel={t("switchLocale")}
      securityNotice={t("securityNotice")}
    >
      <LoginForm
        locale={locale}
        nextPath={safeNext}
        turnstileSiteKey={process.env.NEXT_PUBLIC_TURNSTILE_SITE_KEY}
        copy={{
          emailLabel: t("emailLabel"),
          emailPlaceholder: t("emailPlaceholder"),
          passwordLabel: t("passwordLabel"),
          submit: t("login.submit"),
          passkeyButton: t("login.passkeyButton"),
          forgotLink: t("login.forgotLink"),
          signupPrompt: t("login.signupPrompt"),
          signupLink: t("login.signupLink"),
          working: t("working"),
          errors,
        }}
      />
    </AuthShell>
  );
}
