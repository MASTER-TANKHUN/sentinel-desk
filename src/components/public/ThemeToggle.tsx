"use client";

import type { MouseEvent } from "react";

type ThemeMode = "light" | "dark";

interface ThemeToggleProps {
  initialTheme: ThemeMode | null;
  switchToDarkLabel: string;
  switchToLightLabel: string;
}

export function ThemeToggle({
  initialTheme,
  switchToDarkLabel,
  switchToLightLabel,
}: ThemeToggleProps) {
  const initialLabel = initialTheme === "dark" ? switchToLightLabel : switchToDarkLabel;

  function onToggle(e: MouseEvent<HTMLButtonElement>) {
    const html = document.documentElement;
    const attr = html.getAttribute("data-theme");
    const isDark =
      attr === "dark" ||
      (attr !== "light" && window.matchMedia("(prefers-color-scheme: dark)").matches);
    const next: ThemeMode = isDark ? "light" : "dark";
    html.setAttribute("data-theme", next);
    const sec = window.location.protocol === "https:" ? "; Secure" : "";
    // biome-ignore lint/suspicious/noDocumentCookie: UI theme preference cookie (non-sensitive, allowlisted on SSR for 0-FOUC under Strict CSP)
    document.cookie = `sd_theme=${next}; Path=/; Max-Age=31536000; SameSite=Lax${sec}`;
    const nextLabel = next === "dark" ? switchToLightLabel : switchToDarkLabel;
    e.currentTarget.setAttribute("aria-label", nextLabel);
    e.currentTarget.title = nextLabel;
  }

  return (
    <button
      type="button"
      onClick={onToggle}
      aria-label={initialLabel}
      title={initialLabel}
      data-testid="theme-toggle"
      className="btn-press inline-flex h-8 w-8 items-center justify-center rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] text-[var(--ink)] hover:bg-[var(--surface)]"
    >
      <svg
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
        className="theme-icon-sun h-4 w-4 shrink-0"
        aria-hidden="true"
      >
        <circle cx="12" cy="12" r="4" />
        <path d="M12 2v2m0 16v2M4.9 4.9l1.4 1.4m11.4 11.4 1.4 1.4M2 12h2m16 0h2M6.3 17.7l-1.4 1.4M19.1 4.9l-1.4 1.4" />
      </svg>
      <svg
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
        className="theme-icon-moon h-4 w-4 shrink-0"
        aria-hidden="true"
      >
        <path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z" />
      </svg>
    </button>
  );
}
