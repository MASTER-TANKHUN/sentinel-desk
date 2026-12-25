"use client";

import Link from "next/link";
import { usePathname, useSearchParams } from "next/navigation";

/**
 * Breaker #8: Preserves current workspace sub-route (including detail pages & filters)
 * while swapping only the leading `/en` <-> `/th` locale segment.
 */
export function WorkspaceLocaleSwitch({ locale, label }: { locale: "en" | "th"; label: string }) {
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const otherLocale = locale === "th" ? "en" : "th";

  const swappedPath = pathname?.startsWith(`/${locale}`)
    ? `/${otherLocale}${pathname.slice(locale.length + 1)}`
    : `/${otherLocale}/app`;
  const qs = searchParams?.toString() ?? "";
  const href = qs ? `${swappedPath}?${qs}` : swappedPath;

  return (
    <Link
      href={href}
      className="shrink-0 rounded-[4px] border border-[var(--line)] bg-[var(--paper-2)] px-2.5 py-1 text-xs font-medium text-[var(--ink)] hover:border-[var(--line-strong)]"
    >
      {label}
    </Link>
  );
}
