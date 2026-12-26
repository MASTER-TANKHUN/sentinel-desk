import { notFound } from "next/navigation";
import { getTranslations } from "next-intl/server";
import { ProfilePanel } from "@/components/account/ProfilePanel";
import { WorkspaceRateLimited } from "@/components/domain/WorkspaceRateLimited";
import { getAuthErrorMessages } from "@/lib/auth-messages";
import { getStepUpBoxCopy } from "@/lib/step-up-copy";
import { getUserProfile } from "@/server/account/profile";
import { isStepUpFresh } from "@/server/auth/session";
import { requireWorkspacePage } from "@/server/domain/page-session";

export default async function ProfilePage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale: rawLocale } = await params;
  const normalizedLocale = rawLocale === "th" ? "th" : "en";
  const pagePath = `/${normalizedLocale}/app/profile`;
  const page = await requireWorkspacePage(rawLocale, pagePath);
  if (!page.ok) {
    return (
      <WorkspaceRateLimited
        locale={page.locale}
        retryAfterSeconds={page.retryAfterSeconds}
        retryHref={pagePath}
      />
    );
  }
  const { locale, session } = page;

  const [t, profile, errors] = await Promise.all([
    getTranslations({ locale, namespace: "profile" }),
    getUserProfile(session.uid),
    getAuthErrorMessages(locale),
  ]);
  if (!profile) {
    notFound();
  }
  const stepUpCopy = await getStepUpBoxCopy(locale, errors);
  const stepUpFresh = isStepUpFresh(session);

  return (
    <div className="space-y-6">
      <header className="border-b border-[var(--line)] pb-4">
        <h1 className="font-display text-2xl font-bold">{t("title")}</h1>
        <p className="mt-1 text-sm text-[var(--muted)] leading-[1.65]">{t("subtitle")}</p>
      </header>

      <ProfilePanel
        initialProfile={profile}
        stepUpFresh={stepUpFresh}
        copy={{
          identityHeading: t("identityHeading"),
          displayNameLabel: t("displayNameLabel"),
          jobTitleLabel: t("jobTitleLabel"),
          jobTitlePlaceholder: t("jobTitlePlaceholder"),
          bioLabel: t("bioLabel"),
          bioPlaceholder: t("bioPlaceholder"),
          localeLabel: t("localeLabel"),
          localeEn: t("localeEn"),
          localeTh: t("localeTh"),
          avatarPresetLabel: t("avatarPresetLabel"),
          saveButton: t("saveButton"),
          saving: t("saving"),
          savedNotice: t("savedNotice"),
          presets: {
            slate: t("presets.slate"),
            vermilion: t("presets.vermilion"),
            forest: t("presets.forest"),
            cobalt: t("presets.cobalt"),
            amber: t("presets.amber"),
            plum: t("presets.plum"),
          },
          emailHeading: t("emailHeading"),
          currentEmailLabel: t("currentEmailLabel"),
          newEmailLabel: t("newEmailLabel"),
          currentPasswordLabel: t("currentPasswordLabel"),
          requestEmailChange: t("requestEmailChange"),
          emailChangeHint: t("emailChangeHint"),
          emailChangeQueued: t("emailChangeQueued"),
          stepUpHint: t("stepUpHint"),
          errors,
          stepUp: stepUpCopy,
        }}
      />
    </div>
  );
}
