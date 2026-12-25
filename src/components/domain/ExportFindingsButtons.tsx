"use client";

import { Download } from "lucide-react";
import { useState } from "react";
import { coordinatedRefreshSession } from "@/lib/auth-client";

export function ExportFindingsButtons({
  copy,
}: {
  copy: {
    exportCsv: string;
    exportSignedJson: string;
    exportFail: string;
    exportRateLimited: string;
    exportPartial: string;
  };
}) {
  const [busyFormat, setBusyFormat] = useState<"csv" | "json" | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function runExport(format: "csv" | "json", retried = false): Promise<void> {
    setBusyFormat(format);
    setError(null);
    try {
      const url = `/api/v1/findings/export?format=${format}`;
      const res = await fetch(url, {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store",
      });

      // Breaker #6: Seamlessly rotate expired 15m sd_access cookie once before failing download
      if (res.status === 401 && !retried) {
        const refreshed = await coordinatedRefreshSession();
        if (refreshed.ok) {
          return runExport(format, true);
        }
      }

      if (res.status === 429) {
        setError(copy.exportRateLimited);
        return;
      }
      if (!res.ok) {
        setError(copy.exportFail);
        return;
      }

      const blob = await res.blob();
      const objectUrl = URL.createObjectURL(blob);
      try {
        const a = document.createElement("a");
        a.href = objectUrl;
        a.download =
          format === "csv" ? "sentineldesk-findings.csv" : "sentineldesk-findings-signed.json";
        document.body.appendChild(a);
        a.click();
        a.remove();
      } finally {
        URL.revokeObjectURL(objectUrl);
      }
      if (res.headers.get("x-export-complete") === "false") {
        setError(
          copy.exportPartial
            .replace("{count}", res.headers.get("x-export-count") ?? "?")
            .replace("{total}", res.headers.get("x-export-total") ?? "?"),
        );
      }
    } catch {
      setError(copy.exportFail);
    } finally {
      setBusyFormat(null);
    }
  }

  return (
    <div className="flex flex-col items-end gap-1.5 shrink-0">
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          disabled={busyFormat !== null}
          onClick={() => runExport("csv")}
          className="btn-press inline-flex items-center gap-1.5 rounded-[4px] border border-[var(--line-strong)] bg-[var(--surface)] px-3 py-1.5 text-xs font-medium text-[var(--ink)] hover:bg-[var(--paper-2)] disabled:opacity-60"
        >
          <Download className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>{copy.exportCsv}</span>
        </button>
        <button
          type="button"
          disabled={busyFormat !== null}
          onClick={() => runExport("json")}
          className="btn-press inline-flex items-center gap-1.5 rounded-[4px] border border-[var(--line-strong)] bg-[var(--surface)] px-3 py-1.5 text-xs font-medium text-[var(--ink)] hover:bg-[var(--paper-2)] disabled:opacity-60"
        >
          <Download className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>{copy.exportSignedJson}</span>
        </button>
      </div>
      {error ? (
        <p role="alert" className="text-xs font-medium text-[var(--sev-critical)]">
          {error}
        </p>
      ) : null}
    </div>
  );
}
