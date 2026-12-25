import { redirect } from "next/navigation";
import { getTranslations } from "next-intl/server";
import { AuthShell } from "@/components/auth/AuthShell";
import { MfaSetupForm } from "@/components/auth/MfaSetupForm";
import { getAuthErrorMessages } from "@/lib/auth-messages";
import { getStepUpBoxCopy } from "@/lib/step-up-copy";
import { requireMfaSetupSession, requireSession } from "@/server/auth/session";
import { sanitizeRedirectPath } from "@/server/security/redirect";

export default async function MfaSetupPage({
  params,
  searchParams,
}: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<{ next?: string }>;
}) {
  const [{ locale: rawLocale }, query] = await Promise.all([params, searchParams]);
  const locale = rawLocale === "th" ? "th" : "en";

  // Allow ONLY authenticated mfa_setup pre-session or already-authenticated session
  let authorized = false;
  try {
    await requireMfaSetupSession();
    authorized = true;
  } catch {
    try {
      await requireSession();
      authorized = true;
    } catch {
      authorized = false;
    }
  }
  if (!authorized) {
    redirect(`/${locale}/auth/login`);
  }

  const [t, errors] = await Promise.all([
    getTranslations({ locale, namespace: "auth" }),
    getAuthErrorMessages(locale),
  ]);
  const stepUpCopy = await getStepUpBoxCopy(locale, errors);
  const safeNext = query.next ? sanitizeRedirectPath(query.next, `/${locale}/app`) : undefined;

  return (
    <AuthShell
      locale={locale}
      currentPath="/auth/mfa-setup"
      nextPath={safeNext}
      title={t("mfaSetup.title")}
      subtitle={t("mfaSetup.subtitle")}
      backHomeLabel={t("backHome")}
      switchLocaleLabel={t("switchLocale")}
      securityNotice={t("securityNotice")}
    >
      <MfaSetupForm
        locale={locale}
        nextPath={safeNext}
        copy={{
          tabTotp: t("mfaSetup.tabTotp"),
          tabPasskey: t("mfaSetup.tabPasskey"),
          startTotp: t("mfaSetup.startTotp"),
          scanPrompt: t("mfaSetup.scanPrompt"),
          qrAlt: t("mfaSetup.qrAlt"),
          manualKeyLabel: t("mfaSetup.manualKeyLabel"),
          confirmCodeLabel: t("mfaSetup.confirmCodeLabel"),
          confirmTotp: t("mfaSetup.confirmTotp"),
          passkeyNameLabel: t("mfaSetup.passkeyNameLabel"),
          passkeyNamePlaceholder: t("mfaSetup.passkeyNamePlaceholder"),
          defaultPasskeyName: t("mfaSetup.defaultPasskeyName"),
          registerPasskey: t("mfaSetup.registerPasskey"),
          backupReadyTitle: t("mfaSetup.backupReadyTitle"),
          backupReadyBody: t("mfaSetup.backupReadyBody"),
          enterWorkspace: t("mfaSetup.enterWorkspace"),
          working: t("working"),
          errors,
          stepUp: stepUpCopy,
        }}
      />
    </AuthShell>
  );
}
