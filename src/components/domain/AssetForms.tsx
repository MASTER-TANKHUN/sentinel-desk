"use client";

import { Archive, Plus } from "lucide-react";
import { useRouter } from "next/navigation";
import { type FormEvent, useState, useTransition } from "react";
import { authRequestJson } from "@/lib/auth-client";
import type {
  AssetCriticality,
  AssetEnvironment,
  AssetExposure,
  AssetType,
} from "@/server/domain/types";

export interface AssetFormCopy {
  createTitle: string;
  name: string;
  namePlaceholder: string;
  targetHost: string;
  assetType: string;
  environment: string;
  criticality: string;
  exposure: string;
  description: string;
  submit: string;
  saving: string;
  errorGeneric: string;
  typeLabels: Record<AssetType, string>;
  envLabels: Record<AssetEnvironment, string>;
  criticalityLabels: Record<AssetCriticality, string>;
  exposureLabels: Record<AssetExposure, string>;
}

const ASSET_TYPES: AssetType[] = [
  "api",
  "web_app",
  "mobile",
  "infrastructure",
  "cloud",
  "repository",
];
const ASSET_ENVS: AssetEnvironment[] = ["production", "staging", "development", "internal"];
const ASSET_CRITS: AssetCriticality[] = ["critical", "high", "medium", "low"];
const ASSET_EXPOSURES: AssetExposure[] = ["internet", "internal", "restricted"];

export function CreateAssetForm({ copy }: { copy: AssetFormCopy }) {
  const router = useRouter();
  const [name, setName] = useState("");
  const [targetHost, setTargetHost] = useState("");
  const [assetType, setAssetType] = useState<AssetType>("api");
  const [environment, setEnvironment] = useState<AssetEnvironment>("production");
  const [criticality, setCriticality] = useState<AssetCriticality>("high");
  const [exposure, setExposure] = useState<AssetExposure>("internet");
  const [description, setDescription] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await authRequestJson("POST", "/api/v1/assets", {
        name,
        targetHost,
        assetType,
        environment,
        criticality,
        exposure,
        description,
      });
      if (!res.ok) {
        setError(copy.errorGeneric);
        return;
      }
      setName("");
      setTargetHost("");
      setDescription("");
      router.refresh();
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
          <span>{copy.name}</span>
          <input
            required
            maxLength={120}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={copy.namePlaceholder}
            className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
          />
        </label>

        <label className="block space-y-1 text-xs font-medium">
          <span>{copy.targetHost}</span>
          <input
            required
            maxLength={255}
            value={targetHost}
            onChange={(e) => setTargetHost(e.target.value)}
            placeholder="https://api.example.internal"
            className="font-mono-data w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
          />
        </label>
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <label className="block space-y-1 text-xs font-medium">
          <span>{copy.assetType}</span>
          <select
            value={assetType}
            onChange={(e) => setAssetType(e.target.value as AssetType)}
            className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-2.5 py-2 text-sm text-[var(--ink)]"
          >
            {ASSET_TYPES.map((val) => (
              <option key={val} value={val}>
                {copy.typeLabels[val]}
              </option>
            ))}
          </select>
        </label>

        <label className="block space-y-1 text-xs font-medium">
          <span>{copy.environment}</span>
          <select
            value={environment}
            onChange={(e) => setEnvironment(e.target.value as AssetEnvironment)}
            className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-2.5 py-2 text-sm text-[var(--ink)]"
          >
            {ASSET_ENVS.map((val) => (
              <option key={val} value={val}>
                {copy.envLabels[val]}
              </option>
            ))}
          </select>
        </label>

        <label className="block space-y-1 text-xs font-medium">
          <span>{copy.criticality}</span>
          <select
            value={criticality}
            onChange={(e) => setCriticality(e.target.value as AssetCriticality)}
            className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-2.5 py-2 text-sm text-[var(--ink)]"
          >
            {ASSET_CRITS.map((val) => (
              <option key={val} value={val}>
                {copy.criticalityLabels[val]}
              </option>
            ))}
          </select>
        </label>

        <label className="block space-y-1 text-xs font-medium">
          <span>{copy.exposure}</span>
          <select
            value={exposure}
            onChange={(e) => setExposure(e.target.value as AssetExposure)}
            className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-2.5 py-2 text-sm text-[var(--ink)]"
          >
            {ASSET_EXPOSURES.map((val) => (
              <option key={val} value={val}>
                {copy.exposureLabels[val]}
              </option>
            ))}
          </select>
        </label>
      </div>

      <label className="block space-y-1 text-xs font-medium">
        <span>{copy.description}</span>
        <textarea
          rows={2}
          maxLength={2000}
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
        />
      </label>

      {error ? (
        <p role="alert" className="text-xs font-medium text-[var(--sev-critical)]">
          {error}
        </p>
      ) : null}

      <button
        type="submit"
        disabled={busy}
        className="btn-press inline-flex items-center gap-1.5 rounded-[4px] bg-[var(--accent-fill)] px-4 py-2 text-xs font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
      >
        <Plus className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>{busy ? copy.saving : copy.submit}</span>
      </button>
    </form>
  );
}

export function ArchiveAssetButton({
  assetId,
  assetName,
  label,
  errorLabel,
}: {
  assetId: string;
  assetName: string;
  label: string;
  errorLabel: string;
}) {
  const router = useRouter();
  const [isRefreshing, startTransition] = useTransition();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onArchive() {
    setBusy(true);
    setError(null);
    try {
      const res = await authRequestJson("DELETE", `/api/v1/assets/${encodeURIComponent(assetId)}`);
      if (!res.ok) {
        setError(errorLabel);
        return;
      }
      startTransition(() => {
        router.refresh();
      });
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
        disabled={busy || isRefreshing}
        aria-label={`${label}: ${assetName}`}
        onClick={onArchive}
        className="btn-press inline-flex items-center gap-1 rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper-2)] px-2.5 py-1 text-xs font-medium text-[var(--ink)] hover:border-[var(--accent)] disabled:opacity-60"
      >
        <Archive className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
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
