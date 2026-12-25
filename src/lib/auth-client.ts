"use client";

const CSRF_COOKIE_NAMES = ["__Host-sd_csrf", "sd_csrf"] as const;
const REFRESH_LOCK_NAME = "sd-auth-refresh";
const REFRESH_CHANNEL_NAME = "sd-auth-refresh-bc";

export function readCsrfCookie(): string | null {
  if (typeof document === "undefined") {
    return null;
  }
  const entries = document.cookie.split(";");
  const parsed = new Map<string, string>();
  for (const entry of entries) {
    const idx = entry.indexOf("=");
    if (idx === -1) continue;
    const key = entry.slice(0, idx).trim();
    const rawVal = entry.slice(idx + 1).trim();
    try {
      parsed.set(key, decodeURIComponent(rawVal));
    } catch {
      parsed.set(key, rawVal);
    }
  }
  for (const name of CSRF_COOKIE_NAMES) {
    const value = parsed.get(name);
    if (value) {
      return value;
    }
  }
  return null;
}

export async function ensureCsrfToken(forceFetch = false): Promise<string> {
  if (!forceFetch) {
    const existing = readCsrfCookie();
    if (existing) {
      return existing;
    }
  }
  const res = await fetch("/api/auth/csrf", {
    method: "GET",
    credentials: "same-origin",
    cache: "no-store",
  });
  const data = (await res.json()) as { ok?: boolean; csrfToken?: string };
  if (!res.ok || !data.csrfToken) {
    throw new Error("CSRF_INIT_FAILED");
  }
  return data.csrfToken;
}

export interface ApiJsonResponse<T = Record<string, unknown>> {
  ok: boolean;
  status: number;
  data: T & { ok?: boolean; code?: string; reasons?: string[] };
}

const CONTROL_CHAR_RE = /\p{Cc}/u;

export function isSafeClientPath(path: string | undefined): path is string {
  return (
    typeof path === "string" &&
    path.startsWith("/") &&
    !path.startsWith("//") &&
    !path.startsWith("/@") &&
    !path.includes("\\") &&
    !CONTROL_CHAR_RE.test(path)
  );
}

/**
 * OPUS-18 / D4: Reads `#token=...` strictly from `window.location.hash` on the client and
 * immediately scrubs the fragment via `history.replaceState` before any async call.
 */
export function extractAndScrubFragmentToken(): string {
  if (typeof window === "undefined") {
    return "";
  }
  const rawHash = window.location.hash;
  if (!rawHash || rawHash.length <= 1) {
    return "";
  }
  const params = new URLSearchParams(rawHash.slice(1));
  const token = (params.get("token") ?? "").trim();
  window.history.replaceState(null, "", `${window.location.pathname}${window.location.search}`);
  return token;
}

export function resolveAuthErrorMessage(errors: Record<string, string>, code?: string): string {
  if (!code) {
    return errors.GENERIC || "Request failed";
  }
  if (errors[code]) {
    return errors[code];
  }
  if (
    code.includes("CSRF") ||
    code === "ORIGIN_MISMATCH" ||
    code === "CROSS_SITE_FETCH" ||
    code === "MISSING_ORIGIN"
  ) {
    return errors.CSRF_ERROR || errors.GENERIC || "Request failed";
  }
  return errors.GENERIC || "Request failed";
}

export async function authRequestJson<T = Record<string, unknown>>(
  method: "POST" | "PATCH" | "DELETE",
  path: string,
  payload?: Record<string, unknown>,
  options: { refreshCsrf?: boolean; retryOnCsrf?: boolean; retryOnAuth?: boolean } = {},
): Promise<ApiJsonResponse<T>> {
  const csrf = await ensureCsrfToken(options.refreshCsrf ?? false);
  const headers: Record<string, string> = {
    "X-CSRF-Token": csrf,
  };
  let body: string | undefined;
  if (payload !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(payload);
  }
  const res = await fetch(path, {
    method,
    credentials: "same-origin",
    headers,
    body,
  });

  let data = {} as T & { ok?: boolean; code?: string; reasons?: string[] };
  try {
    data = (await res.json()) as typeof data;
  } catch {
    // Non-JSON error body fallback
  }

  // DG3-F-M2 & DG4-10: Seamlessly rotate expired 15m sd_access once on non-auth mutations AND
  // session-authenticated /api/auth/* routes (step-up, passkey enrollment, totp enrollment) when 401 UNAUTHORIZED
  const isSessionAuthRoute =
    path.startsWith("/api/auth/step-up") ||
    path.startsWith("/api/auth/passkeys/register/") ||
    path.startsWith("/api/auth/mfa/totp/");
  const shouldRefreshOn401 =
    res.status === 401 &&
    options.retryOnAuth !== false &&
    (!path.startsWith("/api/auth/") ||
      (isSessionAuthRoute && (data.code === "UNAUTHORIZED" || data.code === "SESSION_EXPIRED")));
  if (shouldRefreshOn401) {
    const refreshed = await coordinatedRefreshSession();
    if (refreshed.ok) {
      return authRequestJson<T>(method, path, payload, {
        refreshCsrf: true,
        retryOnCsrf: false,
        retryOnAuth: false,
      });
    }
  }

  if (
    res.status === 403 &&
    options.retryOnCsrf !== false &&
    typeof data.code === "string" &&
    data.code.includes("CSRF")
  ) {
    return authRequestJson<T>(method, path, payload, {
      refreshCsrf: true,
      retryOnCsrf: false,
      retryOnAuth: options.retryOnAuth,
    });
  }

  return { ok: res.ok, status: res.status, data };
}

export async function authPostJson<T = Record<string, unknown>>(
  path: string,
  payload: Record<string, unknown> = {},
  options: { refreshCsrf?: boolean; retryOnCsrf?: boolean } = {},
): Promise<ApiJsonResponse<T>> {
  return authRequestJson<T>("POST", path, payload, options);
}

export async function authGetJson<T = Record<string, unknown>>(
  path: string,
  retried = false,
): Promise<ApiJsonResponse<T>> {
  const res = await fetch(path, {
    method: "GET",
    credentials: "same-origin",
    cache: "no-store",
  });
  if (res.status === 401 && !retried && !path.startsWith("/api/auth/")) {
    const refreshed = await coordinatedRefreshSession();
    if (refreshed.ok) {
      return authGetJson<T>(path, true);
    }
  }
  let data = {} as T & { ok?: boolean; code?: string; reasons?: string[] };
  try {
    data = (await res.json()) as typeof data;
  } catch {
    // Non-JSON fallback
  }
  return { ok: res.ok, status: res.status, data };
}

interface RefreshBroadcastMsg {
  type: "refreshed" | "failed";
  at: number;
}

let lastCrossTabRefreshAt = 0;

// First check handles fast sibling tabs (350ms); second handles cold-start sibling tabs (+850ms);
// remaining wait clears the server's 5s grace window so an undelivered rotation can be re-issued.
const SIBLING_TAB_RECHECK_MS = 850;
const UNDELIVERED_REFRESH_RETRY_MS = 4_300;

const pause = (ms: number) =>
  new Promise<void>((resolve) => {
    setTimeout(resolve, ms);
  });

async function hasLiveSession(): Promise<boolean> {
  const res = await fetch("/api/auth/me", { credentials: "same-origin", cache: "no-store" });
  return res.ok;
}

async function performSingleRefresh(
  retryOnCsrf = true,
  retryOnConflict = true,
): Promise<{ ok: boolean; status: number }> {
  // If another tab just finished refreshing within 2s, reuse the rotated cookies immediately
  if (Date.now() - lastCrossTabRefreshAt < 2_000) {
    return { ok: true, status: 200 };
  }

  const csrf = (retryOnCsrf ? readCsrfCookie() : null) ?? (await ensureCsrfToken(true));
  const res = await fetch("/api/auth/refresh", {
    method: "POST",
    credentials: "same-origin",
    headers: {
      "X-CSRF-Token": csrf,
    },
  });

  if (res.status === 403 && retryOnCsrf) {
    return performSingleRefresh(false, retryOnConflict);
  }

  if (res.status === 409) {
    // Either a sibling tab is rotating right now, or its answer never reached this browser
    await pause(350);
    if (await hasLiveSession()) {
      return { ok: true, status: 200 };
    }
    if (!retryOnConflict) {
      return { ok: false, status: 409 };
    }
    await pause(SIBLING_TAB_RECHECK_MS);
    if (await hasLiveSession()) {
      return { ok: true, status: 200 };
    }
    await pause(UNDELIVERED_REFRESH_RETRY_MS);
    return performSingleRefresh(true, false);
  }

  const ok = res.ok;
  if (typeof BroadcastChannel !== "undefined") {
    const ch = new BroadcastChannel(REFRESH_CHANNEL_NAME);
    const msg: RefreshBroadcastMsg = { type: ok ? "refreshed" : "failed", at: Date.now() };
    ch.postMessage(msg);
    ch.close();
  }
  if (ok) {
    lastCrossTabRefreshAt = Date.now();
  }
  return { ok, status: res.status };
}

/**
 * Cross-tab coordinated session refresh using Web Locks API (`navigator.locks`)
 * + `BroadcastChannel` per ADR-02 so multiple tabs never collide or revoke each other.
 */
export async function coordinatedRefreshSession(): Promise<{ ok: boolean; status: number }> {
  let channel: BroadcastChannel | null = null;
  if (typeof BroadcastChannel !== "undefined") {
    channel = new BroadcastChannel(REFRESH_CHANNEL_NAME);
    channel.onmessage = (event: MessageEvent<RefreshBroadcastMsg>) => {
      if (event.data?.type === "refreshed") {
        lastCrossTabRefreshAt = event.data.at;
      }
    };
  }

  try {
    if (typeof navigator !== "undefined" && "locks" in navigator && navigator.locks?.request) {
      return await navigator.locks.request(REFRESH_LOCK_NAME, async () => performSingleRefresh());
    }
    return await performSingleRefresh();
  } finally {
    channel?.close();
  }
}
