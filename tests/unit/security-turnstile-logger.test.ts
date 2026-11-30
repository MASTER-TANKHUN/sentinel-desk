import { Writable } from "node:stream";
import { describe, expect, it } from "vitest";
import {
  createSecurityLogger,
  getSecurityLogger,
  REDACTED_LOG_PATHS,
} from "@/server/security/logger";
import { TURNSTILE_VERIFY_URL, verifyTurnstileToken } from "@/server/security/turnstile";

describe("turnstile security module (F18)", () => {
  it("fails closed when secretKey is missing/whitespace and forbids local bypass on Vercel or real prod", async () => {
    expect(
      await verifyTurnstileToken({
        token: "tok",
        secretKey: undefined,
        allowBypassInLocalMode: false,
      }),
    ).toEqual({ ok: false, reason: "TURNSTILE_NOT_CONFIGURED" });

    expect(
      await verifyTurnstileToken({
        token: "tok",
        secretKey: "   ",
        allowBypassInLocalMode: false,
      }),
    ).toEqual({ ok: false, reason: "TURNSTILE_NOT_CONFIGURED" });

    // Local dev bypass succeeds ONLY off-Vercel & non-real-prod
    expect(
      await verifyTurnstileToken({
        token: undefined,
        secretKey: undefined,
        allowBypassInLocalMode: true,
        env: { NODE_ENV: "development" },
      }),
    ).toEqual({ ok: true, bypassed: true });

    // Forbidden on Vercel or real production even if caller passes allowBypassInLocalMode: true
    expect(
      await verifyTurnstileToken({
        token: undefined,
        secretKey: undefined,
        allowBypassInLocalMode: true,
        env: { NODE_ENV: "development", VERCEL: "1" },
      }),
    ).toEqual({ ok: false, reason: "TURNSTILE_BYPASS_FORBIDDEN" });

    expect(
      await verifyTurnstileToken({
        token: undefined,
        secretKey: undefined,
        allowBypassInLocalMode: true,
        env: { NODE_ENV: "production", LOCAL_PENTEST_MODE: "false" },
      }),
    ).toEqual({ ok: false, reason: "TURNSTILE_BYPASS_FORBIDDEN" });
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

  it("sends exact URL, redirect:error, headers, form body and validates action & case-insensitive hostname", async () => {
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
      secretKey: "  secret-key  ",
      expectedHostname: "SentinelDesk.APP",
      expectedAction: "login",
      fetchImpl: okFetch,
    });
    expect(valid).toEqual({ ok: true, bypassed: false });
    expect(seenUrl).toBe(TURNSTILE_VERIFY_URL);
    expect(seenInit?.method).toBe("POST");
    expect(seenInit?.redirect).toBe("error");
    expect(((seenInit?.headers ?? {}) as Record<string, string>)["content-type"]).toBe(
      "application/x-www-form-urlencoded",
    );
    const params = new URLSearchParams(String(seenInit?.body));
    expect(params.get("secret")).toBe("secret-key");
    expect(params.get("response")).toBe("valid-token");
    expect(params.get("remoteip")).toBe("203.0.113.10");

    await verifyTurnstileToken({
      token: "valid-token",
      remoteIp: "unknown",
      secretKey: "secret-key",
      fetchImpl: okFetch,
    });
    expect(new URLSearchParams(String(seenInit?.body)).has("remoteip")).toBe(false);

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

  it("handles network errors, non-200 HTTP errors, invalid/null JSON, and rejected responses cleanly", async () => {
    expect(
      await verifyTurnstileToken({
        token: "t",
        secretKey: "s",
        fetchImpl: async () => {
          throw new Error("ECONNRESET");
        },
      }),
    ).toEqual({ ok: false, reason: "TURNSTILE_NETWORK_ERROR" });

    expect(
      await verifyTurnstileToken({
        token: "t",
        secretKey: "s",
        fetchImpl: async () => new Response("error", { status: 503 }),
      }),
    ).toEqual({ ok: false, reason: "TURNSTILE_HTTP_ERROR" });

    expect(
      await verifyTurnstileToken({
        token: "t",
        secretKey: "s",
        fetchImpl: async () => new Response("not-json", { status: 200 }),
      }),
    ).toEqual({ ok: false, reason: "TURNSTILE_INVALID_JSON" });

    // JSON "null" and "[]" must return TURNSTILE_INVALID_JSON without throwing TypeError (F18c)
    expect(
      await verifyTurnstileToken({
        token: "t",
        secretKey: "s",
        fetchImpl: async () => new Response("null", { status: 200 }),
      }),
    ).toEqual({ ok: false, reason: "TURNSTILE_INVALID_JSON" });

    expect(
      await verifyTurnstileToken({
        token: "t",
        secretKey: "s",
        fetchImpl: async () => new Response("[]", { status: 200 }),
      }),
    ).toEqual({ ok: false, reason: "TURNSTILE_INVALID_JSON" });

    expect(
      await verifyTurnstileToken({
        token: "t",
        secretKey: "s",
        fetchImpl: async () =>
          new Response(
            JSON.stringify({ success: false, "error-codes": ["invalid-input-response"] }),
            { status: 200 },
          ),
      }),
    ).toEqual({
      ok: false,
      reason: "TURNSTILE_REJECTED",
      errorCodes: ["invalid-input-response"],
    });
  });
});

describe("logger security module (Deep Pino redaction — ASVS 5.0 V16 / F19)", () => {
  it("redacts deep nested objects, arrays, mixed-case headers, Error causes, and SentinelDesk domain secrets", () => {
    let captured = "";
    const stream = new Writable({
      write(chunk, _enc, cb) {
        captured += chunk.toString();
        cb();
      },
    });

    const log = createSecurityLogger(stream, { level: "bogus-invalid-level" });

    const innerErr = Object.assign(new Error("inner failure"), { password: "InnerErrPassword!" });
    const outerErr = Object.assign(new Error("outer failure", { cause: innerErr }), {
      privateKey: "-----BEGIN PRIVATE KEY-----LEAK",
      wrappedDek: "WRAPPED_DEK_LEAK",
    });

    log.info(
      {
        event: "auth.attempt",
        password: "SuperSecretPassword123!",
        accessToken: "jwt-secret-value",
        refreshToken: "refresh-secret-value",
        totpSecret: "JBSWY3DPEHPK3PXP",
        nested: {
          newPassword: "NewSecretPassword!",
          currentPassword: "CurSecretPassword!",
          wrappedDek: "NESTED_WRAPPED_DEK",
          dek: "RAW_DEK_HEX",
          privateKey: "NESTED_PRIV_KEY",
          apiKey: "sd_live_secret_api_key",
          "set-cookie": "sd_refresh=secret_refresh",
          cookie: "sd_access=secret",
          authorization: "Bearer sd_live_secret_pat",
        },
        deep: {
          level1: {
            level2: {
              password: "Depth3Password!",
              token: "Depth3Token!",
              secretBase32: "DEPTH3_BASE32_SECRET",
              otpauthUri: "otpauth://totp/SentinelDesk:a?secret=LEAK",
              plaintextCodes: ["ABCD-EFGH-JKLM-NPQR"],
              restrictedEvidence: "CONFIDENTIAL_POC_PAYLOAD",
            },
          },
        },
        req: {
          headers: {
            Authorization: "Bearer CAPITALIZED_TOKEN",
            Cookie: "CAPITALIZED_COOKIE=1",
            "X-CSRF-Token": "CAPITALIZED_CSRF",
          },
        },
        items: [{ password: "ArrayPassword!", secretBase32: "ARRAY_TOTP_SECRET" }],
        err: outerErr,
        safeField: "visible-request-id",
      },
      "login attempt processed",
    );

    expect(captured).toContain("visible-request-id");
    expect(captured).toContain("[Redacted]");
    expect(REDACTED_LOG_PATHS).toContain("wrappedDek");

    for (const secret of [
      "SuperSecretPassword123!",
      "jwt-secret-value",
      "refresh-secret-value",
      "JBSWY3DPEHPK3PXP",
      "NewSecretPassword!",
      "CurSecretPassword!",
      "NESTED_WRAPPED_DEK",
      "RAW_DEK_HEX",
      "NESTED_PRIV_KEY",
      "sd_live_secret_api_key",
      "sd_refresh=secret_refresh",
      "sd_access=secret",
      "sd_live_secret_pat",
      "Depth3Password!",
      "Depth3Token!",
      "DEPTH3_BASE32_SECRET",
      "otpauth://totp/SentinelDesk:a?secret=LEAK",
      "ABCD-EFGH-JKLM-NPQR",
      "CONFIDENTIAL_POC_PAYLOAD",
      "CAPITALIZED_TOKEN",
      "CAPITALIZED_COOKIE=1",
      "CAPITALIZED_CSRF",
      "ArrayPassword!",
      "ARRAY_TOTP_SECRET",
      "InnerErrPassword!",
      "BEGIN PRIVATE KEY",
      "WRAPPED_DEK_LEAK",
    ]) {
      expect(captured, `Secret leaked into logs: ${secret}`).not.toContain(secret);
    }
  });

  it("handles Date, circular references, max-depth truncation, Error without cause, dek vs desk, and valid log levels", () => {
    let captured = "";
    const stream = new Writable({
      write(chunk, _enc, cb) {
        captured += chunk.toString();
        cb();
      },
    });

    const warnLog = createSecurityLogger(stream, { level: "warn" });
    warnLog.info({ ignored: true }, "should not log at warn level");
    expect(captured).toBe("");

    const circular: Record<string, unknown> = { label: "root" };
    circular.self = circular;

    let deep: Record<string, unknown> = { leaf: "deep-leaf" };
    for (let i = 0; i < 15; i++) {
      deep = { next: deep };
    }

    const simpleErr = Object.assign(new Error("boom"), { code: "E_SAFE", dek: "RAW_DEK" });

    warnLog.warn(
      {
        when: new Date("2026-11-29T00:00:00.000Z"),
        circular,
        deep,
        simpleErr,
        desk: "visible-desk-name",
        dek: "TOP_DEK_SECRET",
        nullVal: null,
      },
      "edge cases",
    );

    const parsed = JSON.parse(captured.trim()) as Record<string, unknown>;
    expect(parsed.when).toBe("2026-11-29T00:00:00.000Z");
    expect((parsed.circular as Record<string, unknown>).self).toBe("[Circular]");
    expect(captured).toContain("[Truncated]");
    expect(parsed.desk).toBe("visible-desk-name");
    expect(parsed.dek).toBe("[Redacted]");
    const errOut = parsed.simpleErr as Record<string, unknown>;
    expect(errOut.type).toBe("Error");
    expect(errOut.message).toBe("boom");
    expect(errOut.code).toBe("E_SAFE");
    expect(errOut.dek).toBe("[Redacted]");
    expect("cause" in errOut).toBe(false);
    expect(captured).not.toContain("RAW_DEK");
    expect(captured).not.toContain("TOP_DEK_SECRET");
  });

  it("redacts secrets in child() and nested child().child() bindings and preserves err envelope on log.error(err, msg)", () => {
    let captured = "";
    const stream = new Writable({
      write(chunk, _enc, cb) {
        captured += chunk.toString();
        cb();
      },
    });

    const log = createSecurityLogger(stream, { level: "info" });
    const child = log
      .child({
        requestId: "req-child-1",
        user: {
          password: "ChildPasswordSecret!",
          token: "ChildTokenSecret!",
          privateKey: "ChildPrivateKeySecret!",
        },
        req: {
          headers: {
            Authorization: "Bearer ChildAuthSecret!",
            Cookie: "sd_refresh=ChildCookieSecret!",
          },
        },
      })
      .child({
        nested: {
          wrappedDek: "GrandChildWrappedDekSecret!",
        },
      });

    const directErr = Object.assign(new Error("db write failed"), {
      apiKey: "DirectErrApiKeySecret!",
    });
    child.error(directErr, "operation failed");

    const parsed = JSON.parse(captured.trim()) as Record<string, unknown>;
    expect(parsed.requestId).toBe("req-child-1");
    expect(parsed.msg).toBe("operation failed");
    expect(parsed.type).toBeUndefined();
    const errField = parsed.err as Record<string, unknown>;
    expect(errField).toBeDefined();
    expect(errField.type).toBe("Error");
    expect(errField.message).toBe("db write failed");
    expect(errField.apiKey).toBe("[Redacted]");
    expect(REDACTED_LOG_PATHS).toContain("*.password");
    expect(REDACTED_LOG_PATHS).toContain("*.token");
    expect(REDACTED_LOG_PATHS).toContain("*.secret");

    for (const secret of [
      "ChildPasswordSecret!",
      "ChildTokenSecret!",
      "ChildPrivateKeySecret!",
      "ChildAuthSecret!",
      "ChildCookieSecret!",
      "GrandChildWrappedDekSecret!",
      "DirectErrApiKeySecret!",
    ]) {
      expect(captured, `Child/Error secret leaked: ${secret}`).not.toContain(secret);
    }
  });

  it("caches singleton logger via getSecurityLogger", () => {
    const l1 = getSecurityLogger();
    const l2 = getSecurityLogger();
    expect(l1).toBe(l2);
  });
});
