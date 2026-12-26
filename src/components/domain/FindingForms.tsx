"use client";

import { ArrowRight, Eye, EyeOff, Lock, Plus } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { type FormEvent, lazy, Suspense, useState, useTransition } from "react";
import type { StepUpBoxCopy } from "@/components/account/StepUpBox";
import { authRequestJson } from "@/lib/auth-client";
import type { FindingSeverity, FindingStatus, StrideCategory } from "@/server/domain/types";

const LazyStepUpBox = lazy(() =>
  import("@/components/account/StepUpBox").then((m) => ({ default: m.StepUpBox })),
);

const MAX_RESTRICTED_EVIDENCE_UTF8_BYTES = 16_384;

export interface CreateFindingFormCopy {
  createTitle: string;
  selectAsset: string;
  titleLabel: string;
  strideLabel: string;
  severityLabel: string;
  cvssLabel: string;
  dueDateLabel: string;
  pocLabel: string;
  evidenceLabel: string;
  submit: string;
  saving: string;
  createdBanner: string;
  viewFinding: string;
  evidenceTooLarge: string;
  errorGeneric: string;
  strideLabels: Record<StrideCategory, string>;
  severityLabels: Record<FindingSeverity, string>;
}

const STRIDE_VALUES: StrideCategory[] = [
  "spoofing",
  "tampering",
  "repudiation",
  "information_disclosure",
  "denial_of_service",
  "elevation_of_privilege",
];

const SEVERITY_VALUES: FindingSeverity[] = ["critical", "high", "medium", "low"];

export function CreateFindingForm({
  locale,
  assets,
  copy,
}: {
  locale: "en" | "th";
  assets: Array<{ id: string; name: string }>;
  copy: CreateFindingFormCopy;
}) {
  const router = useRouter();
  const [isRefreshing, startTransition] = useTransition();
  const [assetId, setAssetId] = useState(assets[0]?.id ?? "");
  const [title, setTitle] = useState("");
  const [strideCategory, setStrideCategory] = useState<StrideCategory>("elevation_of_privilege");
  const [severity, setSeverity] = useState<FindingSeverity>("high");
  const [cvssScore, setCvssScore] = useState("7.5");
  const [dueDate, setDueDate] = useState("");
  const [pocMarkdown, setPocMarkdown] = useState("");
  const [restrictedEvidence, setRestrictedEvidence] = useState("");
  const [createdFinding, setCreatedFinding] = useState<{ id: string; code: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setCreatedFinding(null);

    // Breaker #13: Enforce exact 16 KB UTF-8 byte cap client-side so Thai text gives a clear message
    if (
      restrictedEvidence.trim().length > 0 &&
      new TextEncoder().encode(restrictedEvidence).byteLength > MAX_RESTRICTED_EVIDENCE_UTF8_BYTES
    ) {
      setError(copy.evidenceTooLarge);
      return;
    }

    setBusy(true);
    try {
      const res = await authRequestJson<{ finding?: { id: string; code: string } }>(
        "POST",
        "/api/v1/findings",
        {
          assetId,
          title,
          strideCategory,
          severity,
          cvssScore: Number(cvssScore),
          pocMarkdown,
          restrictedEvidence: restrictedEvidence.trim() ? restrictedEvidence : null,
          dueDate: dueDate.trim() ? dueDate.trim() : null,
        },
      );
      if (!res.ok) {
        setError(res.status === 413 ? copy.evidenceTooLarge : copy.errorGeneric);
        return;
      }
      if (res.data.finding?.id && res.data.finding?.code) {
        setCreatedFinding(res.data.finding);
      }
      setTitle("");
      setPocMarkdown("");
      setRestrictedEvidence("");
      setDueDate("");
      startTransition(() => {
        router.refresh();
      });
    } catch {
      setError(copy.errorGeneric);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form
      onSubmit={onSubmit}
      className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5 space-y-4"
    >
      <h2 className="font-display text-base font-bold">{copy.createTitle}</h2>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <label className="block space-y-1 text-xs font-medium">
          <span>{copy.selectAsset}</span>
          <select
            required
            value={assetId}
            onChange={(e) => setAssetId(e.target.value)}
            className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-2.5 py-2 text-sm text-[var(--ink)]"
          >
            {assets.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
              </option>
            ))}
          </select>
        </label>

        <label className="block space-y-1 text-xs font-medium">
          <span>{copy.titleLabel}</span>
          <input
            required
            minLength={3}
            maxLength={180}
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
          />
        </label>
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <label className="block space-y-1 text-xs font-medium">
          <span>{copy.strideLabel}</span>
          <select
            value={strideCategory}
            onChange={(e) => setStrideCategory(e.target.value as StrideCategory)}
            className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-2.5 py-2 text-sm text-[var(--ink)]"
          >
            {STRIDE_VALUES.map((val) => (
              <option key={val} value={val}>
                {copy.strideLabels[val]}
              </option>
            ))}
          </select>
        </label>

        <label className="block space-y-1 text-xs font-medium">
          <span>{copy.severityLabel}</span>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value as FindingSeverity)}
            className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-2.5 py-2 text-sm text-[var(--ink)]"
          >
            {SEVERITY_VALUES.map((val) => (
              <option key={val} value={val}>
                {copy.severityLabels[val]}
              </option>
            ))}
          </select>
        </label>

        <label className="block space-y-1 text-xs font-medium">
          <span>{copy.cvssLabel}</span>
          <input
            required
            type="number"
            min="0"
            max="10"
            step="0.1"
            value={cvssScore}
            onChange={(e) => setCvssScore(e.target.value)}
            className="font-mono-data w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
          />
        </label>

        <label className="block space-y-1 text-xs font-medium">
          <span>{copy.dueDateLabel}</span>
          <input
            type="text"
            placeholder="2026-12-31"
            value={dueDate}
            onChange={(e) => setDueDate(e.target.value)}
            className="font-mono-data w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
          />
        </label>
      </div>

      <label className="block space-y-1 text-xs font-medium">
        <span>{copy.pocLabel}</span>
        <textarea
          rows={3}
          maxLength={32768}
          value={pocMarkdown}
          onChange={(e) => setPocMarkdown(e.target.value)}
          className="font-mono-data w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-xs text-[var(--ink)]"
        />
      </label>

      <label className="block space-y-1 text-xs font-medium">
        <span>{copy.evidenceLabel}</span>
        <textarea
          rows={2}
          maxLength={16384}
          value={restrictedEvidence}
          onChange={(e) => setRestrictedEvidence(e.target.value)}
          className="font-mono-data w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-xs text-[var(--ink)]"
        />
      </label>

      {createdFinding ? (
        <p
          role="status"
          className="flex flex-wrap items-center gap-2 rounded-[4px] border border-[var(--status-verified)] bg-[var(--paper-2)] px-3 py-2 text-xs font-medium text-[var(--status-verified)]"
        >
          <span>
            {copy.createdBanner}: <span className="font-mono-data">{createdFinding.code}</span>
          </span>
          <Link
            href={`/${locale}/app/findings/${createdFinding.id}`}
            className="underline text-[var(--ink)]"
          >
            {copy.viewFinding}
          </Link>
        </p>
      ) : null}

      {error ? (
        <p role="alert" className="text-xs font-medium text-[var(--sev-critical)]">
          {error}
        </p>
      ) : null}

      <button
        type="submit"
        disabled={busy || isRefreshing || !assetId}
        className="btn-press inline-flex items-center gap-1.5 rounded-[4px] bg-[var(--accent-fill)] px-4 py-2 text-xs font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
      >
        <Plus className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>{busy ? copy.saving : copy.submit}</span>
      </button>
    </form>
  );
}

const NEXT_STATUSES: Record<FindingStatus, FindingStatus[]> = {
  open: ["triaged"],
  triaged: ["in_remediation"],
  in_remediation: ["mitigated"],
  mitigated: ["verified", "in_remediation"],
  verified: [],
};

export function FindingTransitionControl({
  findingId,
  currentStatus,
  currentVersion,
  initialSummary,
  statusLabels,
  copy,
}: {
  findingId: string;
  currentStatus: FindingStatus;
  currentVersion: number;
  initialSummary: string;
  statusLabels: Record<FindingStatus, string>;
  copy: {
    lifecycleHeading: string;
    summaryLabel: string;
    summaryRequiredHint: string;
    transitionTo: string;
    errorGeneric: string;
  };
}) {
  const router = useRouter();
  const [isRefreshing, startTransition] = useTransition();
  const [summary, setSummary] = useState(initialSummary);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const targets = NEXT_STATUSES[currentStatus];

  if (targets.length === 0) {
    return null;
  }

  async function onTransition(toStatus: FindingStatus) {
    setBusy(true);
    setError(null);
    try {
      const res = await authRequestJson(
        "POST",
        `/api/v1/findings/${encodeURIComponent(findingId)}/transition`,
        {
          toStatus,
          expectedVersion: currentVersion,
          remediationSummary: summary,
        },
      );
      if (!res.ok) {
        setError(copy.errorGeneric);
        return;
      }
      startTransition(() => {
        router.refresh();
      });
    } catch {
      setError(copy.errorGeneric);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5 space-y-3">
      <h2 className="font-display text-base font-bold">{copy.lifecycleHeading}</h2>
      <p className="text-xs text-[var(--muted)]">{copy.summaryRequiredHint}</p>

      <label className="block space-y-1 text-xs font-medium">
        <span>{copy.summaryLabel}</span>
        <textarea
          rows={2}
          maxLength={4000}
          value={summary}
          onChange={(e) => setSummary(e.target.value)}
          className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
        />
      </label>

      {error ? (
        <p role="alert" className="text-xs font-medium text-[var(--sev-critical)]">
          {error}
        </p>
      ) : null}

      <div className="flex flex-wrap gap-2">
        {targets.map((to) => (
          <button
            key={to}
            type="button"
            disabled={busy || isRefreshing}
            onClick={() => onTransition(to)}
            className="btn-press inline-flex items-center gap-1.5 rounded-[4px] bg-[var(--accent-fill)] px-3.5 py-2 text-xs font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
          >
            <ArrowRight className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>
              {copy.transitionTo}: {statusLabels[to]}
            </span>
          </button>
        ))}
      </div>
    </section>
  );
}

export function RestrictedEvidencePanel({
  findingId,
  hasRestrictedEvidence,
  hasTotp = true,
  hasPasskey = true,
  stepUpCopy,
  copy,
}: {
  findingId: string;
  hasRestrictedEvidence: boolean;
  hasTotp?: boolean;
  hasPasskey?: boolean;
  stepUpCopy?: StepUpBoxCopy;
  copy: {
    evidenceHeading: string;
    evidenceMasked: string;
    revealButton: string;
    revealing: string;
    hideButton: string;
    auditDigestLabel: string;
    noEvidence: string;
    errorGeneric: string;
    errorStepUp: string;
  };
}) {
  const [plaintext, setPlaintext] = useState<string | null>(null);
  const [auditHash, setAuditHash] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [needsStepUp, setNeedsStepUp] = useState(false);

  async function onReveal() {
    setBusy(true);
    setError(null);
    setNeedsStepUp(false);
    try {
      const res = await authRequestJson<{ plaintext?: string; auditEntryHash?: string }>(
        "POST",
        `/api/v1/findings/${encodeURIComponent(findingId)}/evidence`,
      );
      if (!res.ok || typeof res.data.plaintext !== "string") {
        const stale = res.data.code === "STEP_UP_REQUIRED";
        setNeedsStepUp(stale);
        setError(stale ? copy.errorStepUp : copy.errorGeneric);
        return;
      }
      setPlaintext(res.data.plaintext);
      setAuditHash(res.data.auditEntryHash ?? null);
    } catch {
      setError(copy.errorGeneric);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5 space-y-3">
      <div className="flex items-center gap-2">
        <Lock className="h-4 w-4 shrink-0 text-[var(--accent)]" aria-hidden="true" />
        <h2 className="font-display text-base font-bold">{copy.evidenceHeading}</h2>
      </div>

      {!hasRestrictedEvidence ? (
        <p className="text-sm text-[var(--muted)]">{copy.noEvidence}</p>
      ) : plaintext === null ? (
        <div className="space-y-3">
          <p className="text-xs text-[var(--muted)] leading-[1.65]">{copy.evidenceMasked}</p>
          {error ? (
            <p role="alert" className="text-xs font-medium text-[var(--sev-critical)]">
              {error}
            </p>
          ) : null}
          <button
            type="button"
            disabled={busy}
            onClick={onReveal}
            className="btn-press inline-flex items-center gap-1.5 rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper-2)] px-3.5 py-2 text-xs font-semibold text-[var(--ink)] hover:border-[var(--accent)] disabled:opacity-60"
          >
            <Eye className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>{busy ? copy.revealing : copy.revealButton}</span>
          </button>
          {needsStepUp && stepUpCopy ? (
            <Suspense fallback={null}>
              <LazyStepUpBox
                hasTotp={hasTotp}
                hasPasskey={hasPasskey}
                onVerified={() => {
                  setNeedsStepUp(false);
                  setError(null);
                }}
                copy={stepUpCopy}
              />
            </Suspense>
          ) : null}
        </div>
      ) : (
        <div className="space-y-3">
          <pre className="font-mono-data overflow-x-auto whitespace-pre-wrap [overflow-wrap:anywhere] rounded-[4px] border border-[var(--accent)] bg-[var(--paper-2)] p-3 text-xs text-[var(--ink)]">
            {plaintext}
          </pre>
          {auditHash ? (
            <p className="text-xs text-[var(--muted)] break-all">
              {copy.auditDigestLabel}: <span className="font-mono-data">{auditHash}</span>
            </p>
          ) : null}
          <button
            type="button"
            onClick={() => {
              setPlaintext(null);
              setAuditHash(null);
            }}
            className="btn-press inline-flex items-center gap-1.5 rounded-[4px] border border-[var(--line-strong)] bg-[var(--surface)] px-3 py-1.5 text-xs font-medium text-[var(--ink)]"
          >
            <EyeOff className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>{copy.hideButton}</span>
          </button>
        </div>
      )}
    </section>
  );
}
