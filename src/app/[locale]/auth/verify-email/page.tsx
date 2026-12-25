import { getTranslations } from "next-intl/server";
import { AuthShell } from "@/components/auth/AuthShell";
import { VerifyEmailForm } from "@/components/auth/VerifyEmailForm";
import { getAuthErrorMessages } from "@/lib/auth-messages";

export default async function VerifyEmailPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale: rawLocale } = await params;
  const locale = rawLocale === "th" ? "th" : "en";
  const [t, errors] = await Promise.all([
    getTranslations({ locale, namespace: "auth" }),
    getAuthErrorMessages(locale),
  ]);

  return (
    <AuthShell
      locale={locale}
      currentPath="/auth/verify-email"
      hideLocaleSwitch
      title={t("verifyEmail.title")}
      subtitle={t("verifyEmail.subtitle")}
      backHomeLabel={t("backHome")}
      switchLocaleLabel={t("switchLocale")}
      securityNotice={t("securityNotice")}
    >
      <VerifyEmailForm
        locale={locale}
        copy={{
          passwordLabel: t("passwordLabel"),
          passwordHint: t("verifyEmail.passwordHint"),
          resetInstead: t("verifyEmail.resetInstead"),
          submit: t("verifyEmail.submit"),
          successTitle: t("verifyEmail.successTitle"),
          successBody: t("verifyEmail.successBody"),
          missingToken: t("verifyEmail.missingToken"),
          goLogin: t("verifyEmail.goLogin"),
          working: t("working"),
          errors,
        }}
      />
    </AuthShell>
  );
}
