import { getTranslations } from "next-intl/server";
import type { ReactNode } from "react";
import { AppWorkspaceShell } from "@/components/domain/AppWorkspaceShell";
import { requireWorkspacePageSession } from "@/server/domain/page-session";

export default async function WorkspaceLayout({
  children,
  params,
}: {
  children: ReactNode;
  params: Promise<{ locale: string }>;
}) {
  const { locale: rawLocale } = await params;
  const { locale, session } = await requireWorkspacePageSession(
    rawLocale,
    `/${rawLocale === "th" ? "th" : "en"}/app`,
  );
  const t = await getTranslations({ locale, namespace: "appShell" });

  return (
    <AppWorkspaceShell
      locale={locale}
      session={session}
      copy={{
        skipToMain: t("skipToMain"),
        navAria: t("navAria"),
        navDashboard: t("navDashboard"),
        navAssets: t("navAssets"),
        navFindings: t("navFindings"),
        navRemediations: t("navRemediations"),
        navChecklists: t("navChecklists"),
        navTokens: t("navTokens"),
        navProfile: t("navProfile"),
        navSettings: t("navSettings"),
        navAdmin: t("navAdmin"),
        switchLocale: t("switchLocale"),
        roleLabel: t(`roles.${session.role}`),
        refreshSession: t("refreshSession"),
        refreshOk: t("refreshOk"),
        refreshFail: t("refreshFail"),
        signOut: t("signOut"),
        signOutFail: t("signOutFail"),
      }}
    >
      {children}
    </AppWorkspaceShell>
  );
}
