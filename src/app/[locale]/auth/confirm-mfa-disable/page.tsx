import { getTranslations } from "next-intl/server";
import { AuthShell } from "@/components/auth/AuthShell";
import { ConfirmMfaDisableForm } from "@/components/auth/VerifyEmailForm";
import { getAuthErrorMessages } from "@/lib/auth-messages";
import { getUserProfile } from "@/server/account/profile";
import { requireSession } from "@/server/auth/session";

export default async function ConfirmMfaDisablePage({
  params,
}: {
  params: Promise<{ locale: string }>;
}) {
  const { locale: rawLocale } = await params;
  const locale = rawLocale === "th" ? "th" : "en";
  let activeUid: string | null = null;
  try {
    activeUid = (await requireSession()).uid;
  } catch {
    activeUid = null;
  }

  const [tAuth, tStepUp, errors, profile] = await Promise.all([
    getTranslations({ locale, namespace: "auth" }),
    getTranslations({ locale, namespace: "stepUp" }),
    getAuthErrorMessages(locale),
    activeUid ? getUserProfile(activeUid) : Promise.resolve(null),
  ]);
  // BUG-06: Pass real enrolled factor state when signed in (default passkey-first if profile unavailable)
  const hasTotp = profile ? profile.hasTotp : true;
  const hasPasskey = profile ? profile.passkeyCount > 0 : true;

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
        hasTotp={hasTotp}
        hasPasskey={hasPasskey}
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
