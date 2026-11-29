import { Writable } from "node:stream";
import { describe, expect, it } from "vitest";
import {
  createSecurityLogger,
  getSecurityLogger,
  REDACTED_LOG_PATHS,
} from "@/server/security/logger";
import { TURNSTILE_VERIFY_URL, verifyTurnstileToken } from "@/server/security/turnstile";

describe("turnstile security module", () => {
  it("fails closed when secretKey is missing unless local bypass is explicitly authorized", async () => {
    const blocked = await verifyTurnstileToken({
      token: "tok",
      secretKey: undefined,
      allowBypassInLocalMode: false,
    });
    expect(blocked).toEqual({ ok: false, reason: "TURNSTILE_NOT_CONFIGURED" });

    const bypassed = await verifyTurnstileToken({
      token: undefined,
      secretKey: undefined,
      allowBypassInLocalMode: true,
    });
    expect(bypassed).toEqual({ ok: true, bypassed: true });
  });

  it("rejects empty, whitespace, or oversized (>2048) tokens", async () => {
    expect(await verifyTurnstileToken({ token: "   ", secretKey: "sec" })).toEqual({
      ok: false,
      reason: "MISSING_OR_INVALID_TOKEN",
    });
    expect(await verifyTurnstileToken({ token: "a".repeat(2049), secretKey: "sec" })).toEqual({
      ok: false,
      reason: "MISSING_OR_INVALID_TOKEN",
    });
  });

  it("sends exact URL, headers, form body (including remoteip except unknown) and validates action/hostname", async () => {
    let seenUrl = "";
    let seenInit: RequestInit | undefined;

    const okFetch: typeof fetch = async (url, init) => {
      seenUrl = String(url);
      seenInit = init;
      return new Response(
        JSON.stringify({ success: true, hostname: "sentineldesk.app", action: "login" }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    };

    const valid = await verifyTurnstileToken({
      token: "  valid-token  ",
      remoteIp: "203.0.113.10",
      secretKey: "secret-key",
      expectedHostname: "sentineldesk.app",
      expectedAction: "login",
      fetchImpl: okFetch,
    });
    expect(valid).toEqual({ ok: true, bypassed: false });
    expect(seenUrl).toBe(TURNSTILE_VERIFY_URL);
    expect(seenInit?.method).toBe("POST");
    expect(((seenInit?.headers ?? {}) as Record<string, string>)["content-type"]).toBe(
      "application/x-www-form-urlencoded",
    );
    const params = new URLSearchParams(String(seenInit?.body));
    expect(params.get("secret")).toBe("secret-key");
    expect(params.get("response")).toBe("valid-token");
    expect(params.get("remoteip")).toBe("203.0.113.10");

    // remoteIp === "unknown" must NOT be sent
    await verifyTurnstileToken({
      token: "valid-token",
      remoteIp: "unknown",
      secretKey: "secret-key",
      fetchImpl: okFetch,
    });
    expect(new URLSearchParams(String(seenInit?.body)).has("remoteip")).toBe(false);

    // Mismatched action & hostname fail with distinct reasons
    expect(
      await verifyTurnstileToken({
        token: "valid-token",
        secretKey: "secret-key",
        expectedAction: "signup",
        fetchImpl: okFetch,
      }),
    ).toEqual({ ok: false, reason: "TURNSTILE_ACTION_MISMATCH" });

    expect(
      await verifyTurnstileToken({
        token: "valid-token",
        secretKey: "secret-key",
        expectedHostname: "other.example",
        fetchImpl: okFetch,
      }),
    ).toEqual({ ok: false, reason: "TURNSTILE_HOSTNAME_MISMATCH" });
  });

  it("handles network errors, non-200 HTTP errors, invalid JSON, and rejected responses", async () => {
    const netFail = await verifyTurnstileToken({
      token: "t",
      secretKey: "s",
      fetchImpl: async () => {
        throw new Error("ECONNRESET");
      },
    });
    expect(netFail).toEqual({ ok: false, reason: "TURNSTILE_NETWORK_ERROR" });

    const httpFail = await verifyTurnstileToken({
      token: "t",
      secretKey: "s",
      fetchImpl: async () => new Response("error", { status: 503 }),
    });
    expect(httpFail).toEqual({ ok: false, reason: "TURNSTILE_HTTP_ERROR" });

    const jsonFail = await verifyTurnstileToken({
      token: "t",
      secretKey: "s",
      fetchImpl: async () => new Response("not-json", { status: 200 }),
    });
    expect(jsonFail).toEqual({ ok: false, reason: "TURNSTILE_INVALID_JSON" });

    const rejected = await verifyTurnstileToken({
      token: "t",
      secretKey: "s",
      fetchImpl: async () =>
        new Response(
          JSON.stringify({ success: false, "error-codes": ["invalid-input-response"] }),
          { status: 200 },
        ),
    });
    expect(rejected).toEqual({
      ok: false,
      reason: "TURNSTILE_REJECTED",
      errorCodes: ["invalid-input-response"],
    });
  });
});

describe("logger security module (Pino redaction — ASVS 5.0 V16)", () => {
  it("redacts passwords, tokens, secrets, cookies, and authorization headers and emits structured JSON", () => {
    let captured = "";
    const stream = new Writable({
      write(chunk, _enc, cb) {
        captured += chunk.toString();
        cb();
      },
    });

    const log = createSecurityLogger(stream);
    log.info(
      {
        event: "auth.attempt",
        password: "SuperSecretPassword123!",
        accessToken: "jwt-secret-value",
        refreshToken: "refresh-secret-value",
        totpSecret: "JBSWY3DPEHPK3PXP",
        nested: {
          cookie: "sd_access=secret",
          authorization: "Bearer sd_live_secret_pat",
        },
        safeField: "visible-request-id",
      },
      "login attempt processed",
    );

    const parsed = JSON.parse(captured.trim()) as Record<string, unknown>;
    expect(parsed.service).toBe("sentineldesk");
    expect(typeof parsed.time).toBe("string");
    expect(parsed.safeField).toBe("visible-request-id");
    expect(parsed.password).toBe("[Redacted]");
    expect(parsed.accessToken).toBe("[Redacted]");
    expect(parsed.refreshToken).toBe("[Redacted]");
    expect(parsed.totpSecret).toBe("[Redacted]");
    expect((parsed.nested as Record<string, unknown>).cookie).toBe("[Redacted]");
    expect((parsed.nested as Record<string, unknown>).authorization).toBe("[Redacted]");
    expect(REDACTED_LOG_PATHS).toContain("wrappedDek");
    expect(REDACTED_LOG_PATHS).toContain("privateKey");
  });

  it("caches singleton logger via getSecurityLogger", () => {
    const l1 = getSecurityLogger();
    const l2 = getSecurityLogger();
    expect(l1).toBe(l2);
  });
});
