import { ArrowLeft, ShieldCheck } from "lucide-react";
import type { ReactNode } from "react";

interface AuthShellProps {
  locale: "en" | "th";
  currentPath: string;
  nextPath?: string;
  hideLocaleSwitch?: boolean;
  title: string;
  subtitle: string;
  backHomeLabel: string;
  switchLocaleLabel: string;
  securityNotice: string;
  children: ReactNode;
}

export function AuthShell({
  locale,
  currentPath,
  nextPath,
  hideLocaleSwitch = false,
  title,
  subtitle,
  backHomeLabel,
  switchLocaleLabel,
  securityNotice,
  children,
}: AuthShellProps) {
  const altLocale = locale === "en" ? "th" : "en";
  // Breaker #8: Preserve sanitized `?next=` (rewriting its leading locale segment) across language toggle
  const localizedNext = nextPath
    ? nextPath.replace(/^\/(?:en|th)(?=\/|$)/, `/${altLocale}`)
    : undefined;
  const switchHref = localizedNext
    ? `/${altLocale}${currentPath}?next=${encodeURIComponent(localizedNext)}`
    : `/${altLocale}${currentPath}`;
  return (
    <div className="min-h-screen bg-[var(--paper)] text-[var(--ink)] flex flex-col">
      <header className="border-b border-[var(--line)] bg-[var(--surface)]">
        <div className="mx-auto max-w-5xl px-4 py-3 flex items-center justify-between gap-4">
          {/* Full document <a> navigation across Public <-> Auth CSP boundary (ADR-01) */}
          <a
            href={`/${locale}`}
            className="inline-flex items-center gap-2 text-sm font-medium text-[var(--muted)] hover:text-[var(--ink)]"
          >
            <ArrowLeft className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{backHomeLabel}</span>
          </a>
          <div className="flex items-center gap-3">
            <span className="font-display text-sm font-bold tracking-tight">SentinelDesk</span>
            {!hideLocaleSwitch ? (
              <a
                href={switchHref}
                className="rounded-[4px] border border-[var(--line-strong)] px-2.5 py-1 text-xs font-medium text-[var(--ink)] hover:bg-[var(--paper-2)]"
              >
                {switchLocaleLabel}
              </a>
            ) : null}
          </div>
        </div>
      </header>

      <main className="flex-1 flex items-center justify-center px-4 py-10">
        <section className="w-full max-w-md rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-6 sm:p-7">
          <div className="mb-6 border-b border-[var(--line)] pb-4">
            <div className="mb-2 inline-flex items-center gap-1.5 text-xs font-medium text-[var(--accent-ink)]">
              <ShieldCheck className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span className="font-mono-data">ASVS 5.0 · L2+L3</span>
            </div>
            <h1 className="font-display text-2xl font-bold text-[var(--ink)]">{title}</h1>
            <p className="mt-1.5 text-sm text-[var(--muted)]">{subtitle}</p>
          </div>

          {children}

          <p className="mt-6 border-t border-[var(--line)] pt-4 text-xs text-[var(--muted)]">
            {securityNotice}
          </p>
        </section>
      </main>
    </div>
  );
}
