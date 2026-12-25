import { AlertOctagon, AlertTriangle, CheckCircle2, Info, ShieldAlert } from "lucide-react";
import type { FindingSeverity, FindingStatus } from "@/server/domain/types";

const SEVERITY_STYLE: Record<FindingSeverity, { color: string; border: string }> = {
  critical: {
    color: "text-[var(--sev-critical)]",
    border: "border-[var(--sev-critical)]",
  },
  high: {
    color: "text-[var(--sev-high)]",
    border: "border-[var(--sev-high)]",
  },
  medium: {
    color: "text-[var(--sev-medium)]",
    border: "border-[var(--sev-medium)]",
  },
  low: {
    color: "text-[var(--sev-low)]",
    border: "border-[var(--sev-low)]",
  },
};

export function SeverityBadge({ severity, label }: { severity: FindingSeverity; label: string }) {
  const style = SEVERITY_STYLE[severity];
  return (
    <span
      className={`inline-flex shrink-0 items-center gap-1 rounded-[4px] border px-2 py-0.5 text-xs font-semibold ${style.color} ${style.border} bg-[var(--surface)]`}
    >
      {severity === "critical" ? (
        <AlertOctagon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      ) : severity === "high" ? (
        <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      ) : severity === "medium" ? (
        <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      ) : (
        <Info className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      )}
      <span>{label}</span>
    </span>
  );
}

export function StatusBadge({
  status,
  label,
}: {
  status: FindingStatus | "in_progress" | "completed";
  label: string;
}) {
  const isVerified = status === "verified" || status === "completed";
  return (
    <span
      className={`inline-flex shrink-0 items-center gap-1 rounded-[4px] border px-2 py-0.5 text-xs font-medium ${
        isVerified
          ? "border-[var(--status-verified)] text-[var(--status-verified)]"
          : "border-[var(--line-strong)] text-[var(--ink)]"
      } bg-[var(--paper-2)]`}
    >
      {isVerified ? <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" /> : null}
      <span>{label}</span>
    </span>
  );
}
