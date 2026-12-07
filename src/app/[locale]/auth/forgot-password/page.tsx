import { getTranslations } from "next-intl/server";
import { AuthShell } from "@/components/auth/AuthShell";
import { ForgotPasswordForm } from "@/components/auth/PasswordResetForms";
import { getAuthErrorMessages } from "@/lib/auth-messages";

export default async function ForgotPasswordPage({
  params,
}: {
  params: Promise<{ locale: string }>;
}) {
  const { locale: rawLocale } = await params;
  const locale = rawLocale === "th" ? "th" : "en";
  const [t, errors] = await Promise.all([
    getTranslations({ locale, namespace: "auth" }),
    getAuthErrorMessages(locale),
  ]);

  return (
    <AuthShell
      locale={locale}
      currentPath="/auth/forgot-password"
      title={t("forgot.title")}
      subtitle={t("forgot.subtitle")}
      backHomeLabel={t("backHome")}
      switchLocaleLabel={t("switchLocale")}
      securityNotice={t("securityNotice")}
    >
      <ForgotPasswordForm
        locale={locale}
        turnstileSiteKey={process.env.NEXT_PUBLIC_TURNSTILE_SITE_KEY}
        copy={{
          emailLabel: t("emailLabel"),
          emailPlaceholder: t("emailPlaceholder"),
          submit: t("forgot.submit"),
          doneTitle: t("forgot.doneTitle"),
          doneBody: t("forgot.doneBody"),
          backLogin: t("forgot.backLogin"),
          working: t("working"),
          errors,
        }}
      />
    </AuthShell>
  );
}
