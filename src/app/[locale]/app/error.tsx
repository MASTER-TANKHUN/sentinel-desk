"use client";

import { AlertOctagon } from "lucide-react";
import Link from "next/link";
import { useParams } from "next/navigation";

export default function WorkspaceError({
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
    <section className="mx-auto max-w-lg rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-6 space-y-4">
      <div className="flex items-center gap-2 text-[var(--sev-critical)]">
        <AlertOctagon className="h-5 w-5 shrink-0" aria-hidden="true" />
        <h1 className="font-display text-lg font-bold">
          {isTh ? "ไม่สามารถประมวลผลคำขอในพื้นที่ทำงานได้" : "Workspace request interrupted"}
        </h1>
      </div>
      <p className="text-sm text-[var(--muted)] leading-[1.65]">
        {isTh
          ? "เซิร์ฟเวอร์ไม่สามารถทำรายการนี้ได้ ระบบไม่เปิดเผยรายละเอียดข้อผิดพลาดภายใน"
          : "The server could not complete this operation. Internal error details are suppressed."}
      </p>
      {digest ? (
        <p className="text-xs text-[var(--muted)] break-all">
          {isTh ? "รหัสอ้างอิง" : "Reference ID"}: <span className="font-mono-data">{digest}</span>
        </p>
      ) : null}
      <div className="flex flex-wrap gap-3">
        <button
          type="button"
          onClick={() => reset()}
          className="btn-press rounded-[4px] bg-[var(--accent-fill)] px-4 py-2 text-sm font-semibold text-[var(--accent-contrast)]"
        >
          {isTh ? "ลองใหม่อีกครั้ง" : "Try again"}
        </button>
        <Link
          href={`/${locale}/app`}
          className="rounded-[4px] border border-[var(--line-strong)] px-4 py-2 text-sm font-medium text-[var(--ink)]"
        >
          {isTh ? "กลับหน้าแดชบอร์ด" : "Return to dashboard"}
        </Link>
      </div>
    </section>
  );
}
