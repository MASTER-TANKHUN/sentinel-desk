"use client";

import { useEffect } from "react";
import "./globals.css";

function readThemeCookie(): "light" | "dark" | null {
  const match = /(?:^|;\s*)sd_theme=(light|dark)(?:;|$)/.exec(document.cookie);
  const val = match?.[1];
  return val === "light" || val === "dark" ? val : null;
}

export default function GlobalError({
  error,
  reset,
}: {
  error?: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    const saved = readThemeCookie();
    if (saved) {
      document.documentElement.setAttribute("data-theme", saved);
    }
  }, []);

  const digest = error?.digest;
  return (
    <html lang="en">
      <body className="min-h-screen bg-[var(--paper)] text-[var(--ink)] flex items-center justify-center p-6">
        <main className="w-full max-w-md rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-6 space-y-4">
          <h1 className="font-display text-xl font-bold leading-[1.65]">
            Service temporarily unavailable / <span lang="th">ระบบขัดข้องชั่วคราว</span>
          </h1>
          <p className="text-sm leading-[1.65] text-[var(--muted)]">
            An unexpected error interrupted this request. Internal diagnostics are withheld.
          </p>
          <p lang="th" className="text-sm leading-[1.65] text-[var(--muted)]">
            เกิดข้อผิดพลาดระหว่างประมวลผล ระบบไม่แสดงรายละเอียดภายในเพื่อความปลอดภัย
          </p>
          {digest ? (
            <p className="text-xs text-[var(--muted)] break-all">
              Ref / <span lang="th">รหัสอ้างอิง</span>:{" "}
              <span className="font-mono-data">{digest}</span>
            </p>
          ) : null}
          <div className="flex flex-wrap gap-3 pt-2">
            <button
              type="button"
              onClick={() => reset()}
              className="btn-press rounded-[4px] bg-[var(--accent-fill)] px-4 py-2 text-sm font-semibold text-[var(--accent-contrast)]"
            >
              Retry / <span lang="th">ลองใหม่</span>
            </button>
            {/* eslint-disable-next-line @next/next/no-html-link-for-pages -- Root global-error boundary must perform a full reload outside router context (ADR-01/M11) */}
            <a
              href="/en"
              className="rounded-[4px] border border-[var(--line-strong)] px-4 py-2 text-sm font-medium text-[var(--ink)]"
            >
              Home / <span lang="th">หน้าหลัก</span>
            </a>
          </div>
        </main>
      </body>
    </html>
  );
}
