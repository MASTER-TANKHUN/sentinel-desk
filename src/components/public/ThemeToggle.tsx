"use client";

import { Moon, Sun } from "lucide-react";
import { useEffect, useState } from "react";

type ThemeMode = "light" | "dark";

interface ThemeToggleProps {
  initialTheme: ThemeMode | null;
  switchToDarkLabel: string;
  switchToLightLabel: string;
}

function persistThemeCookie(theme: ThemeMode): void {
  const secure = window.location.protocol === "https:" ? "; Secure" : "";
  // biome-ignore lint/suspicious/noDocumentCookie: UI theme preference cookie (non-sensitive, allowlisted on SSR for 0-FOUC under Strict CSP)
  document.cookie = `sd_theme=${theme}; Path=/; Max-Age=31536000; SameSite=Lax${secure}`;
}

export function ThemeToggle({
  initialTheme,
  switchToDarkLabel,
  switchToLightLabel,
}: ThemeToggleProps) {
  const [resolved, setResolved] = useState<ThemeMode>(initialTheme ?? "light");

  useEffect(() => {
    const attr = document.documentElement.getAttribute("data-theme");
    if (attr === "light" || attr === "dark") {
      setResolved(attr);
      return;
    }
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const sync = () => {
      const currentAttr = document.documentElement.getAttribute("data-theme");
      if (currentAttr !== "light" && currentAttr !== "dark") {
        setResolved(mq.matches ? "dark" : "light");
      }
    };
    sync();
    mq.addEventListener("change", sync);
    return () => mq.removeEventListener("change", sync);
  }, []);

  const isDark = resolved === "dark";
  const label = isDark ? switchToLightLabel : switchToDarkLabel;

  function handleToggle() {
    const next: ThemeMode = isDark ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    persistThemeCookie(next);
    setResolved(next);
  }

  return (
    <button
      type="button"
      onClick={handleToggle}
      aria-label={label}
      title={label}
      data-testid="theme-toggle"
      className="btn-press inline-flex h-8 w-8 items-center justify-center rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] text-[var(--ink)] hover:bg-[var(--surface)]"
    >
      {isDark ? (
        <Sun className="h-4 w-4 shrink-0" aria-hidden="true" />
      ) : (
        <Moon className="h-4 w-4 shrink-0" aria-hidden="true" />
      )}
    </button>
  );
}
