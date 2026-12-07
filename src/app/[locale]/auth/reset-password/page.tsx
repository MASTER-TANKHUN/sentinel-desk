import { getTranslations } from "next-intl/server";
import { AuthShell } from "@/components/auth/AuthShell";
import { ResetPasswordForm } from "@/components/auth/PasswordResetForms";
import { getAuthErrorMessages } from "@/lib/auth-messages";

export default async function ResetPasswordPage({
  params,
  searchParams,
}: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<{ token?: string }>;
}) {
  const [{ locale: rawLocale }, query] = await Promise.all([params, searchParams]);
  const locale = rawLocale === "th" ? "th" : "en";
  const [t, errors] = await Promise.all([
    getTranslations({ locale, namespace: "auth" }),
    getAuthErrorMessages(locale),
  ]);

  return (
    <AuthShell
      locale={locale}
      currentPath="/auth/reset-password"
      title={t("reset.title")}
      subtitle={t("reset.subtitle")}
      backHomeLabel={t("backHome")}
      switchLocaleLabel={t("switchLocale")}
      securityNotice={t("securityNotice")}
    >
      <ResetPasswordForm
        locale={locale}
        token={typeof query.token === "string" ? query.token : ""}
        copy={{
          newPasswordLabel: t("newPasswordLabel"),
          passwordHint: t("passwordHint"),
          submit: t("reset.submit"),
          successTitle: t("reset.successTitle"),
          successBody: t("reset.successBody"),
          missingToken: t("reset.missingToken"),
          requestNewLink: t("reset.requestNewLink"),
          goLogin: t("reset.goLogin"),
          working: t("working"),
          errors,
        }}
      />
    </AuthShell>
  );
}
