import "server-only";

export const TURNSTILE_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

export interface VerifyTurnstileInput {
  token: string | undefined;
  remoteIp?: string;
  secretKey?: string;
  allowBypassInLocalMode?: boolean;
  expectedAction?: string;
  expectedHostname?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  env?: Readonly<Record<string, string | undefined>>;
}

export type VerifyTurnstileResult =
  | { ok: true; bypassed: boolean }
  | { ok: false; reason: string; errorCodes?: string[] };

interface TurnstileApiResponse {
  success?: boolean;
  action?: string;
  hostname?: string;
  "error-codes"?: string[];
}

function isLocalBypassAllowed(env: Readonly<Record<string, string | undefined>>): boolean {
  const isVercel = env.VERCEL === "1" || Boolean(env.VERCEL_ENV);
  const isRealProd = env.NODE_ENV === "production" && env.LOCAL_PENTEST_MODE !== "true";
  return !isVercel && !isRealProd;
}

export async function verifyTurnstileToken(
  input: VerifyTurnstileInput,
): Promise<VerifyTurnstileResult> {
  const secretKey = input.secretKey?.trim();
  if (!secretKey) {
    if (input.allowBypassInLocalMode === true) {
      if (!isLocalBypassAllowed(input.env ?? process.env)) {
        return { ok: false, reason: "TURNSTILE_BYPASS_FORBIDDEN" };
      }
      return { ok: true, bypassed: true };
    }
    return { ok: false, reason: "TURNSTILE_NOT_CONFIGURED" };
  }

  const trimmedToken = input.token?.trim();
  if (!trimmedToken || trimmedToken.length > 2048) {
    return { ok: false, reason: "MISSING_OR_INVALID_TOKEN" };
  }

  const form = new URLSearchParams();
  form.set("secret", secretKey);
  form.set("response", trimmedToken);
  if (input.remoteIp && input.remoteIp !== "unknown") {
    form.set("remoteip", input.remoteIp);
  }

  const fetcher = input.fetchImpl ?? fetch;
  const timeoutMs = input.timeoutMs ?? 5_000;

  let response: Response;
  try {
    response = await fetcher(TURNSTILE_VERIFY_URL, {
      method: "POST",
      redirect: "error",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: form.toString(),
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch {
    return { ok: false, reason: "TURNSTILE_NETWORK_ERROR" };
  }

  if (!response.ok) {
    return { ok: false, reason: "TURNSTILE_HTTP_ERROR" };
  }

  let parsed: unknown;
  try {
    parsed = await response.json();
  } catch {
    return { ok: false, reason: "TURNSTILE_INVALID_JSON" };
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, reason: "TURNSTILE_INVALID_JSON" };
  }

  const body = parsed as TurnstileApiResponse;
  if (body.success !== true) {
    return {
      ok: false,
      reason: "TURNSTILE_REJECTED",
      errorCodes: body["error-codes"],
    };
  }

  if (input.expectedAction && body.action !== input.expectedAction) {
    return { ok: false, reason: "TURNSTILE_ACTION_MISMATCH" };
  }

  if (
    input.expectedHostname &&
    body.hostname?.toLowerCase() !== input.expectedHostname.toLowerCase()
  ) {
    return { ok: false, reason: "TURNSTILE_HOSTNAME_MISMATCH" };
  }

  return { ok: true, bypassed: false };
}
