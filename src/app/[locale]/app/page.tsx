import { ShieldCheck } from "lucide-react";
import { redirect } from "next/navigation";
import { getTranslations } from "next-intl/server";
import { AppSessionBar } from "@/components/auth/AppSessionBar";
import { AuthError, requireSession, type VerifiedSession } from "@/server/auth/session";

export default async function AuthenticatedAppPage({
  params,
}: {
  params: Promise<{ locale: string }>;
}) {
  const { locale: rawLocale } = await params;
  const locale = rawLocale === "th" ? "th" : "en";

  let session: VerifiedSession;
  try {
    session = await requireSession();
  } catch (err) {
    // DG-M6: Only attempt silent refresh on 401 auth errors; let unexpected DB/runtime failures surface to error boundary
    if (err instanceof AuthError && err.status === 401) {
      redirect(`/${locale}/auth/resume?next=${encodeURIComponent(`/${locale}/app`)}`);
    }
    throw err;
  }

  const t = await getTranslations({ locale, namespace: "appShell" });

  return (
    <div className="min-h-screen bg-[var(--paper)] text-[var(--ink)]">
      <header className="border-b border-[var(--line)] bg-[var(--surface)]">
        <div className="mx-auto max-w-5xl px-4 py-3 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-5 w-5 text-[var(--accent)]" aria-hidden="true" />
            <span className="font-display text-base font-bold">SentinelDesk</span>
          </div>
          <AppSessionBar
            locale={locale}
            copy={{
              refreshSession: t("refreshSession"),
              refreshOk: t("refreshOk"),
              refreshFail: t("refreshFail"),
              signOut: t("signOut"),
            }}
          />
        </div>
      </header>

      <main className="mx-auto max-w-5xl px-4 py-8">
        <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-6">
          <h1 className="font-display text-2xl font-bold">{t("workspaceReady")}</h1>
          <dl className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-3 border-t border-[var(--line)] pt-4">
            <div className="min-w-0">
              <dt className="text-xs text-[var(--muted)]">{t("signedInAs")}</dt>
              <dd className="mt-1 font-medium break-all">{session.email}</dd>
            </div>
            <div>
              <dt className="text-xs text-[var(--muted)]">{t("mfaMethod")}</dt>
              <dd className="font-mono-data mt-1 text-sm uppercase">{session.mfaMethod}</dd>
            </div>
            <div>
              <dt className="text-xs text-[var(--muted)]">{t("role")}</dt>
              <dd className="font-mono-data mt-1 text-sm uppercase">{session.role}</dd>
            </div>
          </dl>
        </section>
      </main>
    </div>
  );
}
