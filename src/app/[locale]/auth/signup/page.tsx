import { getTranslations } from "next-intl/server";
import { AuthShell } from "@/components/auth/AuthShell";
import { SignupForm } from "@/components/auth/SignupForm";
import { getAuthErrorMessages } from "@/lib/auth-messages";

export default async function SignupPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale: rawLocale } = await params;
  const locale = rawLocale === "th" ? "th" : "en";
  const [t, errors] = await Promise.all([
    getTranslations({ locale, namespace: "auth" }),
    getAuthErrorMessages(locale),
  ]);

  return (
    <AuthShell
      locale={locale}
      currentPath="/auth/signup"
      title={t("signup.title")}
      subtitle={t("signup.subtitle")}
      backHomeLabel={t("backHome")}
      switchLocaleLabel={t("switchLocale")}
      securityNotice={t("securityNotice")}
    >
      <SignupForm
        locale={locale}
        turnstileSiteKey={process.env.NEXT_PUBLIC_TURNSTILE_SITE_KEY}
        copy={{
          displayNameLabel: t("displayNameLabel"),
          displayNamePlaceholder: t("displayNamePlaceholder"),
          emailLabel: t("emailLabel"),
          emailPlaceholder: t("emailPlaceholder"),
          passwordLabel: t("passwordLabel"),
          passwordHint: t("passwordHint"),
          submit: t("signup.submit"),
          loginPrompt: t("signup.loginPrompt"),
          loginLink: t("signup.loginLink"),
          checkEmailTitle: t("signup.checkEmailTitle"),
          checkEmailBody: t("signup.checkEmailBody"),
          working: t("working"),
          errors,
        }}
      />
    </AuthShell>
  );
}
