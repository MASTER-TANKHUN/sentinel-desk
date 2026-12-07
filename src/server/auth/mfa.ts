import "server-only";
import { appendAuditLog } from "@/server/audit/log";
import { enqueueEmailInTransaction } from "@/server/mail/outbox";
import { generateBackupCodes, verifyAndConsumeBackupCode } from "@/server/security/backup-codes";
import {
  buildTotpAad,
  decryptEnvelope,
  type EnvelopeCiphertext,
  encryptEnvelope,
} from "@/server/security/envelope";
import { timingSafeEqualHex } from "@/server/security/hkdf";
import { ROUTE_RATE_LIMITS } from "@/server/security/rate-limit";
import { generateTotpEnrollment, verifyTotpCode } from "@/server/security/totp";
import { generateOpaqueToken, hashTokenSha256, type RequestMeta } from "./helpers";
import { createSessionRecord, type IssuedSessionTokens, type UserDocument } from "./session";
import { type AuthServiceDeps, resolveAuthDeps } from "./types";

const TOTP_SETUP_TTL_MS = 10 * 60_000;
const TOTP_SETUP_MAX_ATTEMPTS = 5;
const MFA_CHALLENGE_MAX_ATTEMPTS = 5;

interface TotpSetupTokenDoc {
  uid: string;
  purpose: string;
  pendingTotpEnc: EnvelopeCiphertext;
  attempts?: number;
  expiresAt: string;
  usedAt: string | null;
}

interface MfaChallengeDoc {
  challengeHash: string;
  uid: string;
  uaHash: string;
  sessionVersion?: number;
  attempts: number;
  expiresAt: string;
  consumedAt: string | null;
}

export type StartTotpSetupResult =
  | {
      ok: true;
      setupToken: string;
      qrSvg: string;
      secretBase32: string;
      otpauthUri: string;
    }
  | {
      ok: false;
      status: 429;
      code: "RATE_LIMITED";
      retryAfterSeconds?: number;
    };

export async function startTotpSetup(
  user: { uid: string; email: string },
  rawDeps: AuthServiceDeps = {},
): Promise<StartTotpSetupResult> {
  const deps = resolveAuthDeps(rawDeps);
  const rl = await deps.rateLimiter.consume(
    "mfaSetupUser",
    user.uid,
    ROUTE_RATE_LIMITS.mfaSetupUser,
  );
  if (!rl.allowed) {
    return {
      ok: false,
      status: 429,
      code: "RATE_LIMITED",
      retryAfterSeconds: rl.retryAfterSeconds,
    };
  }

  const enrollment = await generateTotpEnrollment(user.email);
  const pendingTotpEnc = await encryptEnvelope(
    enrollment.secretBase32,
    buildTotpAad(user.uid),
    deps.kms,
  );

  const setupToken = generateOpaqueToken(32);
  const tokenHash = hashTokenSha256(setupToken);
  const nowMs = deps.now();

  await deps.db
    .collection("auth_tokens")
    .doc(tokenHash)
    .create({
      uid: user.uid,
      purpose: "totp_setup",
      pendingTotpEnc,
      attempts: 0,
      expiresAt: new Date(nowMs + TOTP_SETUP_TTL_MS).toISOString(),
      usedAt: null,
      createdAt: new Date(nowMs).toISOString(),
    });

  return {
    ok: true,
    setupToken,
    qrSvg: enrollment.qrSvg,
    secretBase32: enrollment.secretBase32,
    otpauthUri: enrollment.otpauthUri,
  };
}

export type ConfirmTotpSetupResult =
  | {
      ok: true;
      backupCodes: string[];
      tokens?: IssuedSessionTokens;
      alertOutboxId: string;
    }
  | {
      ok: false;
      status: 400 | 401 | 409 | 429;
      code: "INVALID_SETUP_TOKEN" | "INVALID_TOTP_CODE" | "TOTP_ALREADY_ENABLED" | "RATE_LIMITED";
      retryAfterSeconds?: number;
    };

export async function confirmTotpSetup(
  input: {
    uid: string;
    setupToken: string;
    code: string;
    issueSession: boolean;
  },
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<ConfirmTotpSetupResult> {
  const deps = resolveAuthDeps(rawDeps);
  const rl = await deps.rateLimiter.consume(
    "mfaSetupUser",
    input.uid,
    ROUTE_RATE_LIMITS.mfaSetupUser,
  );
  if (!rl.allowed) {
    return {
      ok: false,
      status: 429,
      code: "RATE_LIMITED",
      retryAfterSeconds: rl.retryAfterSeconds,
    };
  }

  const trimmedToken = input.setupToken.trim();
  if (trimmedToken.length < 16 || trimmedToken.length > 256) {
    return { ok: false, status: 400, code: "INVALID_SETUP_TOKEN" };
  }

  const tokenHash = hashTokenSha256(trimmedToken);
  const tokenRef = deps.db.collection("auth_tokens").doc(tokenHash);
  const tokenSnap = await tokenRef.get();
  if (!tokenSnap.exists) {
    return { ok: false, status: 400, code: "INVALID_SETUP_TOKEN" };
  }
  const tokenDoc = tokenSnap.data() as TotpSetupTokenDoc;
  const nowMs = deps.now();
  const expMs = Date.parse(tokenDoc.expiresAt);
  if (
    tokenDoc.purpose !== "totp_setup" ||
    tokenDoc.uid !== input.uid ||
    tokenDoc.usedAt !== null ||
    (tokenDoc.attempts ?? 0) >= TOTP_SETUP_MAX_ATTEMPTS ||
    !Number.isFinite(expMs) ||
    expMs <= nowMs
  ) {
    return { ok: false, status: 400, code: "INVALID_SETUP_TOKEN" };
  }

  const secretBase32 = await decryptEnvelope(
    tokenDoc.pendingTotpEnc,
    buildTotpAad(input.uid),
    deps.kms,
  );

  const check = verifyTotpCode({
    secretBase32,
    code: input.code,
    uid: input.uid,
    hmacKey: deps.getTotpReplayKey(),
    usedHashes: [],
    nowMs,
  });

  if (!check.valid || check.matchedStep === undefined) {
    const exhausted = await deps.db.runTransaction(async (tx) => {
      const freshSnap = await tx.get(tokenRef);
      if (!freshSnap.exists) return true;
      const fresh = freshSnap.data() as TotpSetupTokenDoc;
      if (fresh.usedAt !== null || (fresh.attempts ?? 0) >= TOTP_SETUP_MAX_ATTEMPTS) {
        return true;
      }
      const nextAttempts = (fresh.attempts ?? 0) + 1;
      tx.update(tokenRef, { attempts: nextAttempts });
      return false;
    });
    return {
      ok: false,
      status: 400,
      code: exhausted ? "INVALID_SETUP_TOKEN" : "INVALID_TOTP_CODE",
    };
  }

  const { plaintextCodes, hashedCodes } = generateBackupCodes(input.uid, deps.getBackupCodeKey());
  const nowIso = new Date(nowMs).toISOString();

  const txOut = await deps.db.runTransaction(async (tx) => {
    const freshTokenSnap = await tx.get(tokenRef);
    const userRef = deps.db.collection("users").doc(input.uid);
    const userSnap = await tx.get(userRef);
    if (!freshTokenSnap.exists || !userSnap.exists) {
      return { ok: false as const, status: 400 as const, code: "INVALID_SETUP_TOKEN" as const };
    }
    const freshToken = freshTokenSnap.data() as TotpSetupTokenDoc;
    if (freshToken.usedAt !== null || (freshToken.attempts ?? 0) >= TOTP_SETUP_MAX_ATTEMPTS) {
      return { ok: false as const, status: 400 as const, code: "INVALID_SETUP_TOKEN" as const };
    }
    const user = userSnap.data() as UserDocument;
    if (user.status !== "active" || !user.emailVerified) {
      return { ok: false as const, status: 400 as const, code: "INVALID_SETUP_TOKEN" as const };
    }
    // P2-01: Pre-MFA setup flow cannot mint a session or overwrite MFA once mfaEnabled is true
    if (input.issueSession && user.mfaEnabled) {
      return { ok: false as const, status: 401 as const, code: "INVALID_SETUP_TOKEN" as const };
    }
    // P2-03: Active-session enrollment must not silently overwrite an existing TOTP secret
    if (!input.issueSession && user.totpSecretEnc) {
      return { ok: false as const, status: 409 as const, code: "TOTP_ALREADY_ENABLED" as const };
    }

    tx.update(tokenRef, { usedAt: nowIso });
    tx.update(userRef, {
      mfaEnabled: true,
      totpSecretEnc: tokenDoc.pendingTotpEnc,
      totpLastAcceptedStep: check.matchedStep,
      totpUsedHashes: check.nextUsedHashes,
      backupCodeHashes: hashedCodes,
      updatedAt: nowIso,
    });

    const alertOutboxId = await enqueueEmailInTransaction(tx, deps.db, deps.kms, {
      toEmail: user.email,
      template: "mfa_changed_alert",
      locale: user.locale ?? "en",
      payload: { displayName: user.displayName },
    });

    return { ok: true as const, user, alertOutboxId };
  });

  if (!txOut.ok) {
    return { ok: false, status: txOut.status, code: txOut.code };
  }

  let tokens: IssuedSessionTokens | undefined;
  if (input.issueSession) {
    tokens = await createSessionRecord(
      {
        uid: txOut.user.uid,
        role: txOut.user.role,
        sessionVersion: txOut.user.sessionVersion,
        uaHash: reqMeta.uaHash,
        ipHash: reqMeta.ipHash,
        userAgentSummary: reqMeta.userAgentSummary,
        mfaMethod: "totp",
      },
      {
        db: deps.db,
        jwtSecretHex: deps.jwtSecretHex,
        csrfSecretHex: deps.csrfSecretHex,
        refreshMacKey: deps.refreshMacKey,
        now: deps.now,
      },
    );
  }

  await appendAuditLog(
    {
      eventType: "auth.mfa.totp_enabled",
      actorUid: txOut.user.uid,
      targetType: "user",
      targetId: txOut.user.uid,
      outcome: "success",
      ipHash: reqMeta.ipHash,
      userAgentSummary: reqMeta.userAgentSummary,
      requestId: reqMeta.requestId,
    },
    {
      db: deps.db,
      signingPrivateKeyPem: deps.signingPrivateKeyPem,
      now: () => new Date(deps.now()),
    },
  );

  return {
    ok: true,
    backupCodes: plaintextCodes,
    tokens,
    alertOutboxId: txOut.alertOutboxId,
  };
}

export type VerifyMfaChallengeResult =
  | { ok: true; tokens: IssuedSessionTokens }
  | {
      ok: false;
      status: 401 | 429;
      code: "INVALID_CHALLENGE" | "INVALID_MFA_CODE" | "RATE_LIMITED";
      retryAfterSeconds?: number;
    };

export async function verifyMfaChallenge(
  input: {
    challengeToken: string;
    method: "totp" | "backup";
    code: string;
  },
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<VerifyMfaChallengeResult> {
  const deps = resolveAuthDeps(rawDeps);

  const rl = await deps.rateLimiter.consume("mfaVerify", reqMeta.ip64, ROUTE_RATE_LIMITS.mfaVerify);
  if (!rl.allowed) {
    return {
      ok: false,
      status: 429,
      code: "RATE_LIMITED",
      retryAfterSeconds: rl.retryAfterSeconds,
    };
  }

  const trimmed = input.challengeToken.trim();
  if (trimmed.length < 16 || trimmed.length > 256) {
    return { ok: false, status: 401, code: "INVALID_CHALLENGE" };
  }

  const challengeHash = hashTokenSha256(trimmed);
  const challengeRef = deps.db.collection("mfa_challenges").doc(challengeHash);
  const challengeSnap = await challengeRef.get();
  if (!challengeSnap.exists) {
    return { ok: false, status: 401, code: "INVALID_CHALLENGE" };
  }

  const challenge = challengeSnap.data() as MfaChallengeDoc;
  const nowMs = deps.now();
  const expMs = Date.parse(challenge.expiresAt);
  if (
    challenge.consumedAt !== null ||
    challenge.attempts >= MFA_CHALLENGE_MAX_ATTEMPTS ||
    !Number.isFinite(expMs) ||
    expMs <= nowMs ||
    !timingSafeEqualHex(challenge.uaHash, reqMeta.uaHash)
  ) {
    return { ok: false, status: 401, code: "INVALID_CHALLENGE" };
  }

  const userRef = deps.db.collection("users").doc(challenge.uid);
  const userSnap = await userRef.get();
  if (!userSnap.exists) {
    return { ok: false, status: 401, code: "INVALID_CHALLENGE" };
  }
  const preUser = userSnap.data() as UserDocument;
  if (
    preUser.status !== "active" ||
    !preUser.emailVerified ||
    !preUser.mfaEnabled ||
    (challenge.sessionVersion !== undefined && preUser.sessionVersion !== challenge.sessionVersion)
  ) {
    return { ok: false, status: 401, code: "INVALID_CHALLENGE" };
  }

  // Decrypt TOTP outside transaction (KMS call), then verify + consume atomically inside transaction
  let decryptedTotpSecret: string | null = null;
  if (input.method === "totp") {
    if (!preUser.totpSecretEnc) {
      return { ok: false, status: 401, code: "INVALID_MFA_CODE" };
    }
    decryptedTotpSecret = await decryptEnvelope(
      preUser.totpSecretEnc,
      buildTotpAad(preUser.uid),
      deps.kms,
    );
  }

  const nowIso = new Date(nowMs).toISOString();
  const txDecision = await deps.db.runTransaction(async (tx) => {
    const [freshChallengeSnap, freshUserSnap] = await Promise.all([
      tx.get(challengeRef),
      tx.get(userRef),
    ]);
    if (!freshChallengeSnap.exists || !freshUserSnap.exists) {
      return { ok: false as const, code: "INVALID_CHALLENGE" as const };
    }
    const freshChallenge = freshChallengeSnap.data() as MfaChallengeDoc;
    const freshExp = Date.parse(freshChallenge.expiresAt);
    if (
      freshChallenge.consumedAt !== null ||
      freshChallenge.attempts >= MFA_CHALLENGE_MAX_ATTEMPTS ||
      !Number.isFinite(freshExp) ||
      freshExp <= nowMs
    ) {
      return { ok: false as const, code: "INVALID_CHALLENGE" as const };
    }

    const user = freshUserSnap.data() as UserDocument;
    if (
      user.status !== "active" ||
      !user.emailVerified ||
      !user.mfaEnabled ||
      (freshChallenge.sessionVersion !== undefined &&
        user.sessionVersion !== freshChallenge.sessionVersion)
    ) {
      return { ok: false as const, code: "INVALID_CHALLENGE" as const };
    }

    if (input.method === "totp") {
      const check = verifyTotpCode({
        secretBase32: decryptedTotpSecret ?? "",
        code: input.code,
        uid: user.uid,
        hmacKey: deps.getTotpReplayKey(),
        usedHashes: user.totpUsedHashes ?? [],
        lastAcceptedStep: user.totpLastAcceptedStep,
        nowMs,
      });

      if (!check.valid || check.matchedStep === undefined) {
        tx.update(challengeRef, { attempts: freshChallenge.attempts + 1 });
        return { ok: false as const, code: "INVALID_MFA_CODE" as const, uid: user.uid };
      }

      tx.update(challengeRef, { consumedAt: nowIso });
      tx.update(userRef, {
        totpLastAcceptedStep: check.matchedStep,
        totpUsedHashes: check.nextUsedHashes,
        updatedAt: nowIso,
      });
      return { ok: true as const, user };
    }

    const backupCheck = verifyAndConsumeBackupCode(
      user.uid,
      input.code,
      user.backupCodeHashes ?? [],
      deps.getBackupCodeKey(),
    );
    if (!backupCheck.valid) {
      tx.update(challengeRef, { attempts: freshChallenge.attempts + 1 });
      return { ok: false as const, code: "INVALID_MFA_CODE" as const, uid: user.uid };
    }

    tx.update(challengeRef, { consumedAt: nowIso });
    tx.update(userRef, {
      backupCodeHashes: backupCheck.remainingHashes,
      updatedAt: nowIso,
    });
    return { ok: true as const, user };
  });

  if (!txDecision.ok) {
    if (txDecision.code === "INVALID_MFA_CODE") {
      // ADR-03: Unauthenticated MFA failures pass actorUid: null to avoid single-shard contention
      await appendAuditLog(
        {
          eventType: "auth.mfa.verify_failed",
          actorUid: null,
          targetType: "user",
          targetId: txDecision.uid ?? "anonymous",
          outcome: "failure",
          ipHash: reqMeta.ipHash,
          userAgentSummary: reqMeta.userAgentSummary,
          requestId: reqMeta.requestId,
          metadata: { method: input.method },
        },
        {
          db: deps.db,
          signingPrivateKeyPem: deps.signingPrivateKeyPem,
          now: () => new Date(deps.now()),
        },
      );
    }
    return { ok: false, status: 401, code: txDecision.code };
  }

  const tokens = await createSessionRecord(
    {
      uid: txDecision.user.uid,
      role: txDecision.user.role,
      sessionVersion: txDecision.user.sessionVersion,
      uaHash: reqMeta.uaHash,
      ipHash: reqMeta.ipHash,
      userAgentSummary: reqMeta.userAgentSummary,
      mfaMethod: input.method,
    },
    {
      db: deps.db,
      jwtSecretHex: deps.jwtSecretHex,
      csrfSecretHex: deps.csrfSecretHex,
      refreshMacKey: deps.refreshMacKey,
      now: deps.now,
    },
  );

  await appendAuditLog(
    {
      eventType: "auth.mfa.verified",
      actorUid: txDecision.user.uid,
      targetType: "session",
      targetId: tokens.sid,
      outcome: "success",
      ipHash: reqMeta.ipHash,
      userAgentSummary: reqMeta.userAgentSummary,
      requestId: reqMeta.requestId,
      metadata: { method: input.method, familyId: tokens.familyId },
    },
    {
      db: deps.db,
      signingPrivateKeyPem: deps.signingPrivateKeyPem,
      now: () => new Date(deps.now()),
    },
  );

  return { ok: true, tokens };
}
