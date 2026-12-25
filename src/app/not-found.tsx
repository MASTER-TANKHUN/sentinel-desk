import { cookies } from "next/headers";

export const dynamic = "force-dynamic";

export default async function RootNotFound() {
  const cookieStore = await cookies();
  const rawTheme = cookieStore.get("sd_theme")?.value;
  const themeAttr = rawTheme === "light" || rawTheme === "dark" ? rawTheme : undefined;

  return (
    <html lang="en" data-theme={themeAttr}>
      <body className="min-h-screen bg-[var(--paper)] text-[var(--ink)]">
        <main className="mx-auto flex min-h-screen max-w-[var(--measure)] flex-col justify-center px-6 py-16">
          <p className="font-mono-data text-xs text-[var(--muted)]">HTTP 404</p>
          <h1 className="font-display mt-3 text-3xl font-bold text-[var(--ink)]">
            Resource not found
          </h1>
          <p className="mt-3 text-sm text-[var(--muted)]">
            The requested route does not exist or is unavailable.
          </p>
          <div className="mt-6">
            {/* ADR-01: Full-document navigation crossing private/404 -> public CSP boundary */}
            {/* eslint-disable-next-line @next/next/no-html-link-for-pages -- ADR-01 intentional full-document CSP zone reload */}
            <a
              href="/en"
              className="btn-press inline-flex items-center rounded-[var(--radius-sm)] bg-[var(--accent-fill)] px-4 py-2 text-sm font-medium text-[var(--accent-contrast)]"
            >
              Return to SentinelDesk
            </a>
          </div>
        </main>
      </body>
    </html>
  );
}
