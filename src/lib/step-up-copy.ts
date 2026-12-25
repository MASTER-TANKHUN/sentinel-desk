import "server-only";
import { getTranslations } from "next-intl/server";
import type { StepUpBoxCopy } from "@/components/account/StepUpBox";
import { getAuthErrorMessages } from "./auth-messages";

export async function getStepUpBoxCopy(
  locale: "en" | "th",
  preloadedErrors?: Record<string, string>,
): Promise<StepUpBoxCopy> {
  const [t, errors] = await Promise.all([
    getTranslations({ locale, namespace: "stepUp" }),
    preloadedErrors ? Promise.resolve(preloadedErrors) : getAuthErrorMessages(locale),
  ]);

  return {
    title: t("title"),
    description: t("description"),
    tabTotp: t("tabTotp"),
    tabPasskey: t("tabPasskey"),
    totpLabel: t("totpLabel"),
    verifyTotp: t("verifyTotp"),
    verifyPasskey: t("verifyPasskey"),
    verifying: t("verifying"),
    verifiedBadge: t("verifiedBadge"),
    verifiedHint: t("verifiedHint"),
    noTotp: t("noTotp"),
    noPasskey: t("noPasskey"),
    errors,
  };
}
