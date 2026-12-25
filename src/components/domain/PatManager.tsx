"use client";

import { EyeOff, KeyRound, Trash2 } from "lucide-react";
import { useRouter } from "next/navigation";
import { type FormEvent, lazy, Suspense, useState } from "react";
import type { StepUpBoxCopy } from "@/components/account/StepUpBox";
import { authRequestJson } from "@/lib/auth-client";
import type { PatScope } from "@/server/domain/types";

const LazyStepUpBox = lazy(() =>
  import("@/components/account/StepUpBox").then((m) => ({ default: m.StepUpBox })),
);

const SCOPE_OPTIONS: PatScope[] = [
  "assets:read",
  "assets:write",
  "findings:read",
  "findings:write",
  "remediations:read",
  "remediations:write",
  "checklists:read",
  "checklists:write",
];

export function CreatePatForm({
  locale,
  hasTotp = true,
  hasPasskey = true,
  stepUpCopy,
  copy,
}: {
  locale: "en" | "th";
  hasTotp?: boolean;
  hasPasskey?: boolean;
  stepUpCopy?: StepUpBoxCopy;
  copy: {
    createTitle: string;
    nameLabel: string;
    namePlaceholder: string;
    expiryLabel: string;
    scopesLabel: string;
    submit: string;
    saving: string;
    onceTitle: string;
    onceBody: string;
    dismissSecret: string;
    errorGeneric: string;
    errorStepUp: string;
    signInAgain: string;
  };
}) {
  const router = useRouter();
  const [name, setName] = useState("");
  const [expiresInDays, setExpiresInDays] = useState("90");
  const [scopes, setScopes] = useState<PatScope[]>(["assets:read", "findings:read"]);
  const [issuedSecret, setIssuedSecret] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [needsStepUp, setNeedsStepUp] = useState(false);

  function toggleScope(scope: PatScope) {
    setScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope],
    );
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNeedsStepUp(false);
    setIssuedSecret(null);
    try {
      const res = await authRequestJson<{ rawToken?: string }>("POST", "/api/app/tokens", {
        name,
        scopes,
        expiresInDays: Number(expiresInDays),
      });
      if (!res.ok || !res.data.rawToken) {
        const stale = res.data.code === "STEP_UP_REQUIRED";
        setNeedsStepUp(stale);
        setError(stale ? copy.errorStepUp : copy.errorGeneric);
        return;
      }
      setIssuedSecret(res.data.rawToken);
      setName("");
      router.refresh();
    } catch {
      setError(copy.errorGeneric);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      {issuedSecret ? (
        <section className="rounded-[6px] border-2 border-[var(--accent)] bg-[var(--surface)] p-5 space-y-3">
          {/* DG3-F-M1: Live region announces ONLY the non-secret heading; raw PAT stays outside aria-live */}
          <h3 role="status" className="font-display text-sm font-bold text-[var(--accent-ink)]">
            {copy.onceTitle}
          </h3>
          <p className="text-xs text-[var(--muted)] leading-[1.65]">{copy.onceBody}</p>
          <pre className="font-mono-data overflow-x-auto break-all rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper-2)] p-3 text-xs text-[var(--ink)]">
            {issuedSecret}
          </pre>
          <button
            type="button"
            onClick={() => setIssuedSecret(null)}
            className="btn-press inline-flex items-center gap-1.5 rounded-[4px] border border-[var(--line-strong)] bg-[var(--surface)] px-3 py-1.5 text-xs font-medium text-[var(--ink)]"
          >
            <EyeOff className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>{copy.dismissSecret}</span>
          </button>
        </section>
      ) : null}

      <form
        onSubmit={onSubmit}
        className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5 space-y-4"
      >
        <h2 className="font-display text-base font-bold">{copy.createTitle}</h2>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <label className="block space-y-1 text-xs font-medium">
            <span>{copy.nameLabel}</span>
            <input
              required
              minLength={2}
              maxLength={80}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={copy.namePlaceholder}
              className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
            />
          </label>

          <label className="block space-y-1 text-xs font-medium">
            <span>{copy.expiryLabel}</span>
            <input
              required
              type="number"
              min={1}
              max={365}
              value={expiresInDays}
              onChange={(e) => setExpiresInDays(e.target.value)}
              className="font-mono-data w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
            />
          </label>
        </div>

        <fieldset className="space-y-2">
          <legend className="text-xs font-medium">{copy.scopesLabel}</legend>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
            {SCOPE_OPTIONS.map((scope) => (
              <label
                key={scope}
                className="flex min-w-0 items-center gap-2 rounded-[4px] border border-[var(--line)] bg-[var(--paper)] px-2.5 py-1.5 text-xs"
              >
                <input
                  type="checkbox"
                  className="shrink-0"
                  checked={scopes.includes(scope)}
                  onChange={() => toggleScope(scope)}
                />
                <span className="font-mono-data min-w-0 break-all">{scope}</span>
              </label>
            ))}
          </div>
        </fieldset>

        {error ? (
          <p role="alert" className="text-xs font-medium text-[var(--sev-critical)]">
            {error}{" "}
            {needsStepUp && !stepUpCopy ? (
              <a
                href={`/${locale}/auth/login?next=${encodeURIComponent(`/${locale}/app/tokens`)}`}
                className="underline"
              >
                {copy.signInAgain}
              </a>
            ) : null}
          </p>
        ) : null}

        <button
          type="submit"
          disabled={busy || scopes.length === 0}
          className="btn-press inline-flex items-center gap-1.5 rounded-[4px] bg-[var(--accent-fill)] px-4 py-2 text-xs font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
        >
          <KeyRound className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>{busy ? copy.saving : copy.submit}</span>
        </button>
      </form>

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
  );
}

export function RevokePatButton({
  tokenId,
  tokenName,
  label,
  errorLabel,
}: {
  tokenId: string;
  tokenName: string;
  label: string;
  errorLabel: string;
}) {
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onRevoke() {
    setBusy(true);
    setError(null);
    try {
      const res = await authRequestJson("DELETE", `/api/app/tokens/${encodeURIComponent(tokenId)}`);
      if (!res.ok) {
        setError(errorLabel);
        return;
      }
      router.refresh();
    } catch {
      setError(errorLabel);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="inline-flex shrink-0 flex-col items-end gap-1">
      <button
        type="button"
        disabled={busy}
        aria-label={`${label}: ${tokenName}`}
        onClick={onRevoke}
        className="btn-press inline-flex items-center gap-1 rounded-[4px] border border-[var(--sev-critical)] bg-[var(--surface)] px-2.5 py-1 text-xs font-medium text-[var(--sev-critical)] disabled:opacity-60"
      >
        <Trash2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>{label}</span>
      </button>
      {error ? (
        <span role="alert" className="text-xs text-[var(--sev-critical)]">
          {error}
        </span>
      ) : null}
    </div>
  );
}
