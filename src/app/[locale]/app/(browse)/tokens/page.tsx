import { getTranslations } from "next-intl/server";
import { CreatePatForm, RevokePatButton } from "@/components/domain/PatManager";
import { WorkspaceRateLimited } from "@/components/domain/WorkspaceRateLimited";
import { getAuthErrorMessages } from "@/lib/auth-messages";
import { getStepUpBoxCopy } from "@/lib/step-up-copy";
import { getUserProfile } from "@/server/account/profile";
import { listApiTokens } from "@/server/domain/api-tokens";
import { buildRscReadContext, requireWorkspacePage } from "@/server/domain/page-session";

export default async function ApiTokensPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale: rawLocale } = await params;
  const normalizedLocale = rawLocale === "th" ? "th" : "en";
  const pagePath = `/${normalizedLocale}/app/tokens`;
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
  const ctx = buildRscReadContext(session);

  const [t, tokens, profile, errors] = await Promise.all([
    getTranslations({ locale, namespace: "tokens" }),
    listApiTokens(ctx),
    getUserProfile(session.uid),
    getAuthErrorMessages(locale),
  ]);
  const stepUpCopy = await getStepUpBoxCopy(locale, errors);
  const nowMs = Date.now();

  return (
    <div className="space-y-6">
      <header className="border-b border-[var(--line)] pb-4">
        <h1 className="font-display text-2xl font-bold">{t("title")}</h1>
        <p className="mt-1 text-sm text-[var(--muted)] leading-[1.65]">{t("subtitle")}</p>
      </header>

      <CreatePatForm
        locale={locale}
        hasTotp={Boolean(profile?.hasTotp)}
        hasPasskey={(profile?.passkeyCount ?? 0) > 0}
        stepUpCopy={stepUpCopy}
        copy={{
          createTitle: t("createTitle"),
          nameLabel: t("nameLabel"),
          namePlaceholder: t("namePlaceholder"),
          expiryLabel: t("expiryLabel"),
          scopesLabel: t("scopesLabel"),
          submit: t("submit"),
          saving: t("saving"),
          onceTitle: t("onceTitle"),
          onceBody: t("onceBody"),
          dismissSecret: t("dismissSecret"),
          errorGeneric: t("errorGeneric"),
          errorStepUp: t("errorStepUp"),
          signInAgain: t("signInAgain"),
        }}
      />

      <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5">
        {tokens.length === 0 ? (
          <p className="text-sm text-[var(--muted)]">{t("empty")}</p>
        ) : (
          <ul className="divide-y divide-[var(--line)]">
            {tokens.map((tok) => {
              const isExpired = Date.parse(tok.expiresAt) <= nowMs;
              const isRevoked = Boolean(tok.revokedAt) || tok.revokedByReset;
              const isInactive = isRevoked || isExpired;
              const badgeText = isRevoked
                ? t("revokedBadge")
                : isExpired
                  ? t("expiredBadge")
                  : t("activeBadge");
              return (
                <li
                  key={tok.id}
                  className="py-3.5 flex flex-wrap items-center justify-between gap-3"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium [overflow-wrap:anywhere]">{tok.name}</span>
                      <span className="font-mono-data rounded-[4px] border border-[var(--line)] bg-[var(--paper-2)] px-2 py-0.5 text-xs">
                        {tok.prefix}...
                      </span>
                      <span
                        className={`rounded-[4px] border px-2 py-0.5 text-xs font-medium ${
                          isInactive
                            ? "border-[var(--sev-critical)] text-[var(--sev-critical)]"
                            : "border-[var(--status-verified)] text-[var(--status-verified)]"
                        }`}
                      >
                        {badgeText}
                      </span>
                    </div>
                    <p className="font-mono-data text-xs text-[var(--muted)] break-all">
                      {tok.scopes.join(", ")}
                    </p>
                    <p className="text-xs text-[var(--muted)]">
                      {t("expiresAt")}:{" "}
                      <span className="font-mono-data">{tok.expiresAt.slice(0, 10)}</span> ·{" "}
                      {t("lastUsed")}:{" "}
                      {tok.lastUsedAt ? (
                        <span className="font-mono-data">
                          {tok.lastUsedAt.slice(0, 16).replace("T", " ")}
                        </span>
                      ) : (
                        <span>{t("neverUsed")}</span>
                      )}
                    </p>
                  </div>
                  {!isRevoked ? (
                    <RevokePatButton
                      tokenId={tok.id}
                      tokenName={tok.name}
                      label={t("revoke")}
                      errorLabel={t("errorGeneric")}
                    />
                  ) : null}
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}
