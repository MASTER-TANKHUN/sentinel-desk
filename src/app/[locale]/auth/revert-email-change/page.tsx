import { getTranslations } from "next-intl/server";
import { AuthShell } from "@/components/auth/AuthShell";
import { ResetPasswordForm } from "@/components/auth/PasswordResetForms";
import { getAuthErrorMessages } from "@/lib/auth-messages";

export default async function RevertEmailChangePage({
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
      currentPath="/auth/revert-email-change"
      hideLocaleSwitch
      title={t("revertEmailChange.title")}
      subtitle={t("revertEmailChange.subtitle")}
      backHomeLabel={t("backHome")}
      switchLocaleLabel={t("switchLocale")}
      securityNotice={t("securityNotice")}
    >
      <ResetPasswordForm
        locale={locale}
        endpoint="/api/auth/revert-email-change"
        copy={{
          newPasswordLabel: t("newPasswordLabel"),
          passwordHint: t("passwordHint"),
          submit: t("revertEmailChange.submit"),
          successTitle: t("revertEmailChange.successTitle"),
          successBody: t("revertEmailChange.successBody"),
          missingToken: t("revertEmailChange.missingToken"),
          goLogin: t("revertEmailChange.goLogin"),
          working: t("working"),
          errors,
        }}
      />
    </AuthShell>
  );
}
