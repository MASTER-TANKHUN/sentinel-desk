"use client";

import { RefreshCw } from "lucide-react";
import { useEffect, useRef } from "react";
import { coordinatedRefreshSession, isSafeClientPath } from "@/lib/auth-client";

const RESUME_GUARD_KEY = "sd_resume_guard";
const RESUME_LOOP_WINDOW_MS = 5_000;

export function ResumeSession({
  locale,
  nextPath,
  copy,
}: {
  locale: "en" | "th";
  nextPath: string;
  copy: {
    status: string;
    fallbackLink: string;
  };
}) {
  const safeDest = isSafeClientPath(nextPath) ? nextPath : `/${locale}/app`;
  const loginUrl = `/${locale}/auth/login?next=${encodeURIComponent(safeDest)}`;
  const startedRef = useRef(false);

  useEffect(() => {
    if (startedRef.current) {
      return;
    }
    startedRef.current = true;
    let active = true;
    const nowMs = Date.now();
    try {
      const raw = window.sessionStorage.getItem(RESUME_GUARD_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as { dest?: string; ts?: number };
        if (
          parsed.dest === safeDest &&
          typeof parsed.ts === "number" &&
          nowMs - parsed.ts < RESUME_LOOP_WINDOW_MS
        ) {
          window.sessionStorage.removeItem(RESUME_GUARD_KEY);
          window.location.replace(loginUrl);
          return;
        }
      }
    } catch {
      // sessionStorage unavailable in restricted contexts — fall through safely
    }

    coordinatedRefreshSession()
      .then((res) => {
        if (!active) return;
        try {
          if (res.ok) {
            window.sessionStorage.setItem(
              RESUME_GUARD_KEY,
              JSON.stringify({ dest: safeDest, ts: Date.now() }),
            );
          } else {
            window.sessionStorage.removeItem(RESUME_GUARD_KEY);
          }
        } catch {
          // ignore storage errors
        }
        window.location.replace(res.ok ? safeDest : loginUrl);
      })
      .catch(() => {
        if (!active) return;
        try {
          window.sessionStorage.removeItem(RESUME_GUARD_KEY);
        } catch {
          // ignore storage errors
        }
        window.location.replace(loginUrl);
      });
    return () => {
      active = false;
    };
  }, [safeDest, loginUrl]);

  return (
    <div className="space-y-4">
      <div
        role="status"
        aria-live="polite"
        className="flex items-center gap-2 rounded-[4px] border border-[var(--line)] bg-[var(--paper-2)] px-3 py-2.5 text-sm text-[var(--ink)]"
      >
        <RefreshCw
          className="h-4 w-4 shrink-0 animate-spin text-[var(--accent)]"
          aria-hidden="true"
        />
        <span>{copy.status}</span>
      </div>
      <a
        href={loginUrl}
        className="inline-flex text-xs font-medium text-[var(--accent-ink)] underline underline-offset-4"
      >
        {copy.fallbackLink}
      </a>
    </div>
  );
}
