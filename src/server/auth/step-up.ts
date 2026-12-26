import "server-only";
import {
  type AuthenticationResponseJSON,
  generateAuthenticationOptions,
  type PublicKeyCredentialRequestOptionsJSON,
  type VerifiedAuthenticationResponse,
  verifyAuthenticationResponse,
} from "@simplewebauthn/server";
import { enqueueAuditOutboxInTransaction } from "@/server/audit/log";
import { ttlAtFromMs } from "@/server/firebase/admin";
import { enqueuePreparedEmailInTransaction, prepareEncryptedEmail } from "@/server/mail/outbox";
import { buildTotpAad, decryptEnvelope } from "@/server/security/envelope";
import { timingSafeEqualHex } from "@/server/security/hkdf";
import { ROUTE_RATE_LIMITS } from "@/server/security/rate-limit";
import { verifyTotpCode } from "@/server/security/totp";
import { signWebAuthnChallengeCookie, verifyWebAuthnChallengeCookie } from "./cookies";
import { hashTokenSha256, type RequestMeta } from "./helpers";
import { MFA_ACCOUNT_LOCKOUT_THRESHOLD } from "./mfa";
import type { PasskeyDocument } from "./passkeys";
import {
  isRecoveryProbationActive,
  type SessionDocument,
  type UserDocument,
  type VerifiedSession,
} from "./session";
import { type AuthServiceDeps, drainOrScheduleAuditOutbox, resolveAuthDeps } from "./types";

const STEP_UP_CHALLENGE_TTL_MS = 5 * 60_000;
const MFA_BASE_LOCKOUT_MS = 15 * 60_000;
const MFA_MAX_LOCKOUT_MS = 60 * 60_000;

function computeMfaLockoutMs(failedCount: number): number {
  const step = Math.floor((failedCount - MFA_ACCOUNT_LOCKOUT_THRESHOLD) / 5);
  const multiplier = Math.min(4, 1 << Math.min(2, Math.max(0, step)));
  return Math.min(MFA_MAX_LOCKOUT_MS, MFA_BASE_LOCKOUT_MS * multiplier);
}

interface StepUpWebAuthnTokenDoc {
  uid: string;
  sid: string;
  sessionVersion: number;
  purpose: "webauthn_stepup";
  challenge: string;
  uaHash: string;
  expiresAt: string;
  usedAt: string | null;
}

export type StartPasskeyStepUpResult =
  | {
      ok: true;
      options: PublicKeyCredentialRequestOptionsJSON;
      signedChallengeCookie: string;
    }
  | {
      ok: false;
      status: 400 | 403 | 429;
      code: "NO_PASSKEYS_ENROLLED" | "MFA_RECOVERY_PROBATION" | "RATE_LIMITED";
      retryAfterSeconds?: number;
    };

/**
 * OPUS-23: Starts a WebAuthn passkey assertion challenge strictly scoped to the caller's
 * active session (`uid`, `sid`, `sessionVersion`, `uaHash`) for fresh Step-Up Re-Auth.
 */
export async function startPasskeyStepUp(
  session: VerifiedSession,
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<StartPasskeyStepUpResult> {
  const deps = resolveAuthDeps(rawDeps);
  const rl = await deps.rateLimiter.consume(
    "stepUpUser",
    session.uid,
    ROUTE_RATE_LIMITS.stepUpUser,
  );
  if (!rl.allowed) {
    return {
      ok: false,
      status: 429,
      code: "RATE_LIMITED",
      retryAfterSeconds: rl.retryAfterSeconds,
    };
  }

  const pkSnap = await deps.db
    .collection("passkeys")
    .where("uid", "==", session.uid)
    .limit(10)
    .get();
  if (pkSnap.empty) {
    return { ok: false, status: 400, code: "NO_PASSKEYS_ENROLLED" };
  }
  const nowMs = deps.now();
  const passkeys = pkSnap.docs.map((d) => d.data() as PasskeyDocument);
  const eligiblePasskeys = passkeys.filter(
    (pk) => !isRecoveryProbationActive(pk.recoveryRestrictedUntil, nowMs),
  );
  if (eligiblePasskeys.length === 0) {
    return { ok: false, status: 403, code: "MFA_RECOVERY_PROBATION" };
  }

  const options = await generateAuthenticationOptions({
    rpID: deps.webauthnRpId,
    userVerification: "required",
    allowCredentials: eligiblePasskeys.map((pk) => ({
      id: pk.credentialId,
      transports: pk.transports,
    })),
  });

  const expMs = nowMs + STEP_UP_CHALLENGE_TTL_MS;
  const challengeHash = hashTokenSha256(options.challenge);

  await deps.db
    .collection("auth_tokens")
    .doc(challengeHash)
    .create({
      uid: session.uid,
      sid: session.sid,
      sessionVersion: session.sessionVersion,
      purpose: "webauthn_stepup",
      challenge: options.challenge,
      uaHash: reqMeta.uaHash,
      expiresAt: new Date(expMs).toISOString(),
      ttlAt: ttlAtFromMs(expMs),
      usedAt: null,
      createdAt: new Date(nowMs).toISOString(),
    });

  const signedChallengeCookie = signWebAuthnChallengeCookie(
    challengeHash,
    deps.getWebauthnCookieKey(),
  );

  return { ok: true, options, signedChallengeCookie };
}

export type VerifyStepUpInput =
  | {
      session: VerifiedSession;
      method: "totp";
      code: string;
    }
  | {
      session: VerifiedSession;
      method: "passkey";
      assertionResponse: AuthenticationResponseJSON;
      signedChallengeCookie: string | undefined;
    };

export type VerifyStepUpResult =
  | {
      ok: true;
      stepUpAt: string;
      method: "totp" | "passkey";
    }
  | {
      ok: false;
      status: 400 | 401 | 403 | 429;
      code:
        | "INVALID_MFA_CODE"
        | "TOTP_NOT_ENABLED"
        | "MFA_RECOVERY_PROBATION"
        | "PASSKEY_VERIFICATION_FAILED"
        | "PASSKEY_COUNTER_ANOMALY"
        | "UNAUTHORIZED"
        | "RATE_LIMITED";
      retryAfterSeconds?: number;
      alertOutboxId?: string;
    };

/**
 * OPUS-23: Refreshes `sessions/{sid}.stepUpAt` on an active session via fresh TOTP or Passkey
 * (password-only and backup codes are rejected). Shares per-account MFA lockout and TOTP replay guards.
 */
export async function verifyStepUpReauth(
  input: VerifyStepUpInput,
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<VerifyStepUpResult> {
  const deps = resolveAuthDeps(rawDeps);
  const { session } = input;

  const rl = await deps.rateLimiter.consume(
    "stepUpUser",
    session.uid,
    ROUTE_RATE_LIMITS.stepUpUser,
  );
  if (!rl.allowed) {
    return {
      ok: false,
      status: 429,
      code: "RATE_LIMITED",
      retryAfterSeconds: rl.retryAfterSeconds,
    };
  }

  const nowMs = deps.now();
  const nowIso = new Date(nowMs).toISOString();
  const userRef = deps.db.collection("users").doc(session.uid);
  const sessionRef = deps.db.collection("sessions").doc(session.sid);

  const preUserSnap = await userRef.get();
  if (!preUserSnap.exists) {
    return { ok: false, status: 401, code: "UNAUTHORIZED" };
  }
  const preUser = preUserSnap.data() as UserDocument;
  if (
    preUser.status !== "active" ||
    !preUser.emailVerified ||
    !preUser.mfaEnabled ||
    preUser.sessionVersion !== session.sessionVersion
  ) {
    return { ok: false, status: 401, code: "UNAUTHORIZED" };
  }

  if (preUser.mfaLockedUntil) {
    const lockMs = Date.parse(preUser.mfaLockedUntil);
    if (Number.isFinite(lockMs) && lockMs > nowMs) {
      return {
        ok: false,
        status: 429,
        code: "RATE_LIMITED",
        retryAfterSeconds: Math.max(1, Math.ceil((lockMs - nowMs) / 1000)),
      };
    }
  }

  if (input.method === "totp") {
    if (!preUser.totpSecretEnc) {
      return { ok: false, status: 400, code: "TOTP_NOT_ENABLED" };
    }
    if (isRecoveryProbationActive(preUser.totpRecoveryRestrictedUntil, nowMs)) {
      return { ok: false, status: 403, code: "MFA_RECOVERY_PROBATION" };
    }
    const decryptedTotpSecret = await decryptEnvelope(
      preUser.totpSecretEnc,
      buildTotpAad(session.uid),
      deps.kms,
    );

    type TotpStepUpTx =
      | { ok: true; auditOutboxId: string }
      | {
          ok: false;
          kind: "unauthorized" | "invalid_code" | "recovery_probation";
          auditOutboxId?: string;
        }
      | {
          ok: false;
          kind: "need_lock_email";
          email: string;
          displayName: string;
          locale: "en" | "th";
        }
      | {
          ok: false;
          kind: "locked";
          retryAfterSeconds: number;
          alertOutboxId?: string;
          auditOutboxId?: string;
        };

    let preparedLockEmail: Awaited<ReturnType<typeof prepareEncryptedEmail>> | null = null;

    const runTx = () =>
      deps.db.runTransaction(async (tx): Promise<TotpStepUpTx> => {
        const [uSnap, sSnap] = await Promise.all([tx.get(userRef), tx.get(sessionRef)]);
        if (!uSnap.exists || !sSnap.exists) {
          return { ok: false, kind: "unauthorized" };
        }
        const user = uSnap.data() as UserDocument;
        const sess = sSnap.data() as SessionDocument;
        if (
          user.status !== "active" ||
          !user.emailVerified ||
          !user.mfaEnabled ||
          user.sessionVersion !== session.sessionVersion ||
          sess.uid !== session.uid ||
          sess.revokedAt !== null ||
          sess.rotatedAt !== null ||
          sess.sessionVersion !== user.sessionVersion ||
          !timingSafeEqualHex(sess.uaHash, reqMeta.uaHash)
        ) {
          return { ok: false, kind: "unauthorized" };
        }
        if (user.mfaLockedUntil) {
          const lockMs = Date.parse(user.mfaLockedUntil);
          if (Number.isFinite(lockMs) && lockMs > nowMs) {
            return {
              ok: false,
              kind: "locked",
              retryAfterSeconds: Math.max(1, Math.ceil((lockMs - nowMs) / 1000)),
            };
          }
        }
        // EX-G: Ensure TOTP ciphertext did not rotate between pre-tx KMS decrypt and commit
        if (
          !user.totpSecretEnc ||
          !preUser.totpSecretEnc ||
          user.totpSecretEnc.ciphertext !== preUser.totpSecretEnc.ciphertext ||
          user.totpSecretEnc.iv !== preUser.totpSecretEnc.iv
        ) {
          return { ok: false, kind: "unauthorized" };
        }
        if (isRecoveryProbationActive(user.totpRecoveryRestrictedUntil, nowMs)) {
          return { ok: false, kind: "recovery_probation" };
        }

        const check = verifyTotpCode({
          secretBase32: decryptedTotpSecret,
          code: input.code,
          uid: user.uid,
          hmacKey: deps.getTotpReplayKey(),
          usedHashes: user.totpUsedHashes ?? [],
          lastAcceptedStep: user.totpLastAcceptedStep ?? undefined,
          nowMs,
        });

        if (!check.valid || check.matchedStep === undefined) {
          const nextFailedCount = (user.mfaFailedCount ?? 0) + 1;
          if (nextFailedCount >= MFA_ACCOUNT_LOCKOUT_THRESHOLD) {
            if (!preparedLockEmail) {
              return {
                ok: false,
                kind: "need_lock_email",
                email: user.email,
                displayName: user.displayName,
                locale: user.locale ?? "en",
              };
            }
            const lockDurationMs = computeMfaLockoutMs(nextFailedCount);
            tx.update(userRef, {
              mfaFailedCount: nextFailedCount,
              mfaLockedUntil: new Date(nowMs + lockDurationMs).toISOString(),
              updatedAt: nowIso,
            });
            const alertOutboxId = enqueuePreparedEmailInTransaction(
              tx,
              deps.db,
              preparedLockEmail,
              nowMs,
            );
            const auditOutboxId = enqueueAuditOutboxInTransaction(
              tx,
              deps.db,
              {
                eventType: "auth.mfa.locked",
                actorUid: user.uid,
                targetType: "user",
                targetId: user.uid,
                outcome: "denied",
                ipHash: reqMeta.ipHash,
                userAgentSummary: reqMeta.userAgentSummary,
                requestId: reqMeta.requestId,
                metadata: { method: "step_up_totp", failedCount: nextFailedCount },
              },
              nowMs,
            );
            return {
              ok: false,
              kind: "locked",
              retryAfterSeconds: Math.max(1, Math.ceil(lockDurationMs / 1000)),
              alertOutboxId,
              auditOutboxId,
            };
          }
          tx.update(userRef, { mfaFailedCount: nextFailedCount, updatedAt: nowIso });
          const auditOutboxId = enqueueAuditOutboxInTransaction(
            tx,
            deps.db,
            {
              eventType: "auth.mfa.step_up_failed",
              actorUid: user.uid,
              targetType: "session",
              targetId: session.sid,
              outcome: "failure",
              ipHash: reqMeta.ipHash,
              userAgentSummary: reqMeta.userAgentSummary,
              requestId: reqMeta.requestId,
              metadata: { method: "totp" },
            },
            nowMs,
          );
          return { ok: false, kind: "invalid_code", auditOutboxId };
        }

        tx.update(userRef, {
          totpLastAcceptedStep: check.matchedStep,
          totpUsedHashes: check.nextUsedHashes,
          mfaFailedCount: 0,
          mfaLockedUntil: null,
          updatedAt: nowIso,
        });
        tx.update(sessionRef, {
          stepUpAt: nowIso,
          stepUpScope: "full",
          lastSeenAt: nowIso,
        });
        const auditOutboxId = enqueueAuditOutboxInTransaction(
          tx,
          deps.db,
          {
            eventType: "auth.mfa.step_up_verified",
            actorUid: user.uid,
            targetType: "session",
            targetId: session.sid,
            outcome: "success",
            ipHash: reqMeta.ipHash,
            userAgentSummary: reqMeta.userAgentSummary,
            requestId: reqMeta.requestId,
            metadata: { method: "totp" },
          },
          nowMs,
        );
        return { ok: true, auditOutboxId };
      });

    let decision = await runTx();
    if (!decision.ok && decision.kind === "need_lock_email") {
      preparedLockEmail = await prepareEncryptedEmail(deps.kms, {
        toEmail: decision.email,
        template: "mfa_locked_alert",
        locale: decision.locale,
        payload: { displayName: decision.displayName },
      });
      decision = await runTx();
    }

    if (!decision.ok) {
      if (decision.kind === "locked") {
        await drainOrScheduleAuditOutbox(decision.auditOutboxId, deps);
        return {
          ok: false,
          status: 429,
          code: "RATE_LIMITED",
          retryAfterSeconds: decision.retryAfterSeconds,
          alertOutboxId: decision.alertOutboxId,
        };
      }
      if (decision.kind === "invalid_code") {
        await drainOrScheduleAuditOutbox(decision.auditOutboxId, deps);
        return { ok: false, status: 401, code: "INVALID_MFA_CODE" };
      }
      if (decision.kind === "recovery_probation") {
        return { ok: false, status: 403, code: "MFA_RECOVERY_PROBATION" };
      }
      return { ok: false, status: 401, code: "UNAUTHORIZED" };
    }

    await drainOrScheduleAuditOutbox(decision.auditOutboxId, deps);
    return { ok: true, stepUpAt: nowIso, method: "totp" };
  }

  // Passkey Step-Up verification
  const challengeHash = verifyWebAuthnChallengeCookie(
    input.signedChallengeCookie,
    deps.getWebauthnCookieKey(),
  );
  if (!challengeHash) {
    return { ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" };
  }
  const chRef = deps.db.collection("auth_tokens").doc(challengeHash);

  // DG4-04: Atomically claim single-use challenge before verifying assertion so failed attempts cannot replay it
  const claimed = await deps.db.runTransaction(async (tx) => {
    const chSnap = await tx.get(chRef);
    if (!chSnap.exists) {
      return null;
    }
    const chDoc = chSnap.data() as StepUpWebAuthnTokenDoc;
    const chExpMs = Date.parse(chDoc.expiresAt);
    if (
      chDoc.purpose !== "webauthn_stepup" ||
      chDoc.uid !== session.uid ||
      chDoc.sid !== session.sid ||
      chDoc.sessionVersion !== session.sessionVersion ||
      chDoc.usedAt !== null ||
      !Number.isFinite(chExpMs) ||
      chExpMs <= nowMs ||
      !timingSafeEqualHex(chDoc.uaHash, reqMeta.uaHash)
    ) {
      return null;
    }
    tx.update(chRef, { usedAt: nowIso });
    return chDoc;
  });
  if (!claimed) {
    return { ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" };
  }

  const credId = typeof input.assertionResponse?.id === "string" ? input.assertionResponse.id : "";
  if (credId.length < 8 || credId.length > 512) {
    return { ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" };
  }
  const credHash = hashTokenSha256(credId);
  const passkeyRef = deps.db.collection("passkeys").doc(credHash);
  const pkSnap = await passkeyRef.get();
  if (!pkSnap.exists) {
    return { ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" };
  }
  const passkey = pkSnap.data() as PasskeyDocument;
  if (passkey.uid !== session.uid) {
    return { ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" };
  }
  if (isRecoveryProbationActive(passkey.recoveryRestrictedUntil, nowMs)) {
    return { ok: false, status: 403, code: "MFA_RECOVERY_PROBATION" };
  }

  let verification: VerifiedAuthenticationResponse;
  try {
    verification = await verifyAuthenticationResponse({
      response: input.assertionResponse,
      expectedChallenge: claimed.challenge,
      expectedOrigin: new URL(deps.appBaseUrl).origin,
      expectedRPID: deps.webauthnRpId,
      credential: {
        id: passkey.credentialId,
        publicKey: new Uint8Array(Buffer.from(passkey.publicKey, "base64url")),
        // DG4-04: Pass counter=0 so signature verification always runs before our transactional anomaly guard & ECDSA audit log
        counter: 0,
        transports: passkey.transports,
      },
      requireUserVerification: true,
    });
  } catch {
    return { ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" };
  }

  if (!verification.verified) {
    return { ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" };
  }

  const newCounter = verification.authenticationInfo.newCounter;
  const commitNowMs = deps.now();
  const commitNowIso = new Date(commitNowMs).toISOString();

  const txRes = await deps.db.runTransaction(
    async (
      tx,
    ): Promise<
      | { ok: true; auditOutboxId: string }
      | { ok: false; kind: "locked"; retryAfterSeconds: number }
      | {
          ok: false;
          kind: "failed" | "counter_anomaly" | "recovery_probation";
          auditOutboxId?: string;
        }
    > => {
      const [freshPk, freshUserSnap, freshSessSnap] = await Promise.all([
        tx.get(passkeyRef),
        tx.get(userRef),
        tx.get(sessionRef),
      ]);
      if (!freshPk.exists || !freshUserSnap.exists || !freshSessSnap.exists) {
        return { ok: false, kind: "failed" };
      }
      const fp = freshPk.data() as PasskeyDocument;
      const fu = freshUserSnap.data() as UserDocument;
      const fs = freshSessSnap.data() as SessionDocument;
      const chExpMs = Date.parse(claimed.expiresAt);
      if (
        fp.uid !== session.uid ||
        fu.status !== "active" ||
        !fu.emailVerified ||
        !fu.mfaEnabled ||
        fu.sessionVersion !== session.sessionVersion ||
        fs.uid !== session.uid ||
        fs.revokedAt !== null ||
        fs.rotatedAt !== null ||
        fs.sessionVersion !== fu.sessionVersion ||
        !Number.isFinite(chExpMs) ||
        chExpMs <= commitNowMs ||
        !timingSafeEqualHex(fs.uaHash, reqMeta.uaHash)
      ) {
        return { ok: false, kind: "failed" };
      }
      if (isRecoveryProbationActive(fp.recoveryRestrictedUntil, commitNowMs)) {
        return { ok: false, kind: "recovery_probation" };
      }
      if (fu.mfaLockedUntil) {
        const lockMs = Date.parse(fu.mfaLockedUntil);
        if (Number.isFinite(lockMs) && lockMs > commitNowMs) {
          return {
            ok: false,
            kind: "locked",
            retryAfterSeconds: Math.max(1, Math.ceil((lockMs - commitNowMs) / 1000)),
          };
        }
      }
      // Hardware counter regression check (synced passkeys stay at counter === 0)
      if ((fp.counter > 0 || newCounter > 0) && newCounter <= fp.counter) {
        const auditOutboxId = enqueueAuditOutboxInTransaction(
          tx,
          deps.db,
          {
            eventType: "auth.mfa.passkey_counter_anomaly",
            actorUid: fu.uid,
            targetType: "passkey",
            targetId: credHash,
            outcome: "denied",
            ipHash: reqMeta.ipHash,
            userAgentSummary: reqMeta.userAgentSummary,
            requestId: reqMeta.requestId,
            metadata: { previousCounter: fp.counter, reportedCounter: newCounter, flow: "step_up" },
          },
          commitNowMs,
        );
        return { ok: false, kind: "counter_anomaly", auditOutboxId };
      }

      tx.update(passkeyRef, { counter: newCounter, lastUsedAt: commitNowIso });
      tx.update(userRef, { mfaFailedCount: 0, mfaLockedUntil: null, updatedAt: commitNowIso });
      tx.update(sessionRef, {
        stepUpAt: commitNowIso,
        stepUpScope: "full",
        lastSeenAt: commitNowIso,
      });
      const auditOutboxId = enqueueAuditOutboxInTransaction(
        tx,
        deps.db,
        {
          eventType: "auth.mfa.step_up_verified",
          actorUid: fu.uid,
          targetType: "session",
          targetId: session.sid,
          outcome: "success",
          ipHash: reqMeta.ipHash,
          userAgentSummary: reqMeta.userAgentSummary,
          requestId: reqMeta.requestId,
          metadata: { method: "passkey", credentialIdHash: credHash },
        },
        commitNowMs,
      );
      return { ok: true, auditOutboxId };
    },
  );

  if (!txRes.ok) {
    if (txRes.kind === "locked") {
      return {
        ok: false,
        status: 429,
        code: "RATE_LIMITED",
        retryAfterSeconds: txRes.retryAfterSeconds,
      };
    }
    if (txRes.kind === "counter_anomaly") {
      await drainOrScheduleAuditOutbox(txRes.auditOutboxId, deps);
      return { ok: false, status: 401, code: "PASSKEY_COUNTER_ANOMALY" };
    }
    if (txRes.kind === "recovery_probation") {
      return { ok: false, status: 403, code: "MFA_RECOVERY_PROBATION" };
    }
    return { ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" };
  }

  await drainOrScheduleAuditOutbox(txRes.auditOutboxId, deps);
  return { ok: true, stepUpAt: commitNowIso, method: "passkey" };
}
