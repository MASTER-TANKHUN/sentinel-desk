"use client";

import { AlertOctagon } from "lucide-react";
import { useParams } from "next/navigation";

export default function LocaleError({
  error,
  reset,
}: {
  error?: Error & { digest?: string };
  reset: () => void;
}) {
  const params = useParams<{ locale?: string }>();
  const locale = params?.locale === "th" ? "th" : "en";
  const isTh = locale === "th";
  const digest = error?.digest;

  return (
    <main className="min-h-screen bg-[var(--paper)] text-[var(--ink)] flex items-center justify-center p-6">
      <section className="w-full max-w-md rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-6 space-y-4">
        <div className="flex items-center gap-2 text-[var(--sev-critical)]">
          <AlertOctagon className="h-5 w-5 shrink-0" aria-hidden="true" />
          <h1 className="font-display text-lg font-bold">
            {isTh ? "ไม่สามารถประมวลผลคำขอได้" : "Request interrupted"}
          </h1>
        </div>
        <p className="text-sm text-[var(--muted)] leading-[1.65]">
          {isTh
            ? "เกิดข้อผิดพลาดฝั่งเซิร์ฟเวอร์ ระบบไม่แสดงข้อมูลทางเทคนิคหรือ Stack Trace เพื่อความปลอดภัย"
            : "An unexpected server error occurred. No internal diagnostics or stack traces are exposed."}
        </p>
        {digest ? (
          <p className="text-xs text-[var(--muted)] break-all">
            {isTh ? "รหัสอ้างอิง" : "Reference ID"}: <span className="font-mono-data">{digest}</span>
          </p>
        ) : null}
        <div className="flex flex-wrap gap-3 pt-1">
          <button
            type="button"
            onClick={() => reset()}
            className="btn-press rounded-[4px] bg-[var(--accent-fill)] px-4 py-2 text-sm font-semibold text-[var(--accent-contrast)]"
          >
            {isTh ? "ลองใหม่อีกครั้ง" : "Try again"}
          </button>
          <a
            href={`/${locale}`}
            className="rounded-[4px] border border-[var(--line-strong)] px-4 py-2 text-sm font-medium text-[var(--ink)]"
          >
            {isTh ? "กลับหน้าหลัก" : "Return home"}
          </a>
        </div>
      </section>
    </main>
  );
}
