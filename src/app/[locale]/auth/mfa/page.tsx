import { getTranslations } from "next-intl/server";
import { AuthShell } from "@/components/auth/AuthShell";
import { MfaVerifyForm } from "@/components/auth/MfaVerifyForm";
import { getAuthErrorMessages } from "@/lib/auth-messages";

export default async function MfaVerifyPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale: rawLocale } = await params;
  const locale = rawLocale === "th" ? "th" : "en";
  const [t, errors] = await Promise.all([
    getTranslations({ locale, namespace: "auth" }),
    getAuthErrorMessages(locale),
  ]);

  return (
    <AuthShell
      locale={locale}
      currentPath="/auth/mfa"
      title={t("mfa.title")}
      subtitle={t("mfa.subtitle")}
      backHomeLabel={t("backHome")}
      switchLocaleLabel={t("switchLocale")}
      securityNotice={t("securityNotice")}
    >
      <MfaVerifyForm
        locale={locale}
        copy={{
          tabTotp: t("mfa.tabTotp"),
          tabBackup: t("mfa.tabBackup"),
          tabPasskey: t("mfa.tabPasskey"),
          totpLabel: t("mfa.totpLabel"),
          backupLabel: t("mfa.backupLabel"),
          backupPlaceholder: t("mfa.backupPlaceholder"),
          submit: t("mfa.submit"),
          passkeySubmit: t("mfa.passkeySubmit"),
          missingChallenge: t("mfa.missingChallenge"),
          backLogin: t("mfa.backLogin"),
          working: t("working"),
          errors,
        }}
      />
    </AuthShell>
  );
}
