import { getTranslations } from "next-intl/server";
import { AuthShell } from "@/components/auth/AuthShell";
import { VerifyEmailForm } from "@/components/auth/VerifyEmailForm";
import { getAuthErrorMessages } from "@/lib/auth-messages";

export default async function ConfirmEmailChangePage({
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
      currentPath="/auth/confirm-email-change"
      hideLocaleSwitch
      title={t("confirmEmailChange.title")}
      subtitle={t("confirmEmailChange.subtitle")}
      backHomeLabel={t("backHome")}
      switchLocaleLabel={t("switchLocale")}
      securityNotice={t("securityNotice")}
    >
      <VerifyEmailForm
        locale={locale}
        endpoint="/api/auth/confirm-email-change"
        passwordField="currentPassword"
        inputId="confirm-email-password"
        copy={{
          passwordLabel: t("confirmEmailChange.passwordLabel"),
          passwordHint: t("confirmEmailChange.passwordHint"),
          submit: t("confirmEmailChange.submit"),
          successTitle: t("confirmEmailChange.successTitle"),
          successBody: t("confirmEmailChange.successBody"),
          missingToken: t("confirmEmailChange.missingToken"),
          goLogin: t("confirmEmailChange.goLogin"),
          working: t("working"),
          errors,
        }}
      />
    </AuthShell>
  );
}
