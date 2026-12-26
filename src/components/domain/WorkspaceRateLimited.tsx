import { Clock } from "lucide-react";

/**
 * BUG-03: Rendered cleanly inside workspace pages when `pageRenderUser` (120/min) is exceeded,
 * avoiding an unhandled RSC HTTP 500 error boundary crash loop and noisy server error alerts.
 */
export function WorkspaceRateLimited({
  locale,
  retryAfterSeconds,
  retryHref,
}: {
  locale: "en" | "th";
  retryAfterSeconds: number;
  retryHref: string;
}) {
  const isTh = locale === "th";
  const safeSeconds = Math.max(1, Math.ceil(retryAfterSeconds));

  return (
    <section
      role="alert"
      className="mx-auto max-w-lg rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-6 space-y-4"
    >
      <div className="flex items-center gap-2 text-[var(--sev-high)]">
        <Clock className="h-5 w-5 shrink-0" aria-hidden="true" />
        <h1 className="font-display text-lg font-bold">
          {isTh ? "เปิดหน้าพื้นที่ทำงานถี่เกินกำหนดชั่วคราว" : "Too many workspace page requests"}
        </h1>
      </div>
      <p className="text-sm text-[var(--muted)] leading-[1.65]">
        {isTh
          ? `บัญชีของคุณใช้โควตาการโหลดหน้าพื้นที่ทำงานครบชั่วคราว กรุณารอประมาณ ${safeSeconds} วินาทีแล้วลองเปิดหน้านี้อีกครั้ง`
          : `Your account temporarily reached the workspace page render limit. Wait about ${safeSeconds} seconds before retrying.`}
      </p>
      <div className="flex flex-wrap gap-3">
        <a
          href={retryHref}
          className="btn-press inline-flex items-center rounded-[4px] bg-[var(--accent-fill)] px-4 py-2 text-sm font-semibold text-[var(--accent-contrast)]"
        >
          {isTh ? "ลองเปิดหน้านี้อีกครั้ง" : "Try again"}
        </a>
      </div>
    </section>
  );
}
