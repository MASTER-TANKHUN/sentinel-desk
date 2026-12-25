import { getTranslations } from "next-intl/server";
import { AuthShell } from "@/components/auth/AuthShell";
import { ConfirmMfaDisableForm } from "@/components/auth/VerifyEmailForm";
import { getAuthErrorMessages } from "@/lib/auth-messages";

export default async function ConfirmMfaDisablePage({
  params,
}: {
  params: Promise<{ locale: string }>;
}) {
  const { locale: rawLocale } = await params;
  const locale = rawLocale === "th" ? "th" : "en";
  const [tAuth, tStepUp, errors] = await Promise.all([
    getTranslations({ locale, namespace: "auth" }),
    getTranslations({ locale, namespace: "stepUp" }),
    getAuthErrorMessages(locale),
  ]);

  return (
    <AuthShell
      locale={locale}
      currentPath="/auth/confirm-mfa-disable"
      hideLocaleSwitch
      title={tAuth("confirmMfaDisable.title")}
      subtitle={tAuth("confirmMfaDisable.subtitle")}
      backHomeLabel={tAuth("backHome")}
      switchLocaleLabel={tAuth("switchLocale")}
      securityNotice={tAuth("securityNotice")}
    >
      <ConfirmMfaDisableForm
        locale={locale}
        copy={{
          submit: tAuth("confirmMfaDisable.submit"),
          successTitle: tAuth("confirmMfaDisable.successTitle"),
          successBody: tAuth("confirmMfaDisable.successBody"),
          missingToken: tAuth("confirmMfaDisable.missingToken"),
          needLogin: tAuth("confirmMfaDisable.needLogin"),
          goLogin: tAuth("confirmMfaDisable.goLogin"),
          goSettings: tAuth("confirmMfaDisable.goSettings"),
          working: tAuth("working"),
          errors,
          stepUp: {
            title: tStepUp("title"),
            description: tStepUp("description"),
            tabTotp: tStepUp("tabTotp"),
            tabPasskey: tStepUp("tabPasskey"),
            totpLabel: tStepUp("totpLabel"),
            verifyTotp: tStepUp("verifyTotp"),
            verifyPasskey: tStepUp("verifyPasskey"),
            verifying: tStepUp("verifying"),
            verifiedBadge: tStepUp("verifiedBadge"),
            verifiedHint: tStepUp("verifiedHint"),
            noTotp: tStepUp("noTotp"),
            noPasskey: tStepUp("noPasskey"),
            errors,
          },
        }}
      />
    </AuthShell>
  );
}
