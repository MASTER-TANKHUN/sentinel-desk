import "server-only";
import {
  type AuthenticationResponseJSON,
  type CredentialDeviceType,
  generateAuthenticationOptions,
  generateRegistrationOptions,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
  type VerifiedAuthenticationResponse,
  type VerifiedRegistrationResponse,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type WebAuthnCredential,
} from "@simplewebauthn/server";
import type { Timestamp } from "firebase-admin/firestore";
import { enqueueAuditOutboxInTransaction } from "@/server/audit/log";
import { ttlAtFromMs } from "@/server/firebase/admin";
import { enqueuePreparedEmailInTransaction, prepareEncryptedEmail } from "@/server/mail/outbox";
import { generateBackupCodes } from "@/server/security/backup-codes";
import { timingSafeEqualHex } from "@/server/security/hkdf";
import { ROUTE_RATE_LIMITS } from "@/server/security/rate-limit";
import {
  sealWebAuthnChallengeCookie,
  signWebAuthnChallengeCookie,
  unsealWebAuthnChallengeCookie,
  verifyWebAuthnChallengeCookie,
  WEBAUTHN_SEAL_COOKIE_PREFIX,
} from "./cookies";
import {
  generateOpaqueToken,
  hashTokenSha256,
  isFirestoreAlreadyExistsError,
  type RequestMeta,
} from "./helpers";
import {
  type IssuedSessionTokens,
  isRecoveryProbationActive,
  prepareSessionSecrets,
  RECOVERY_ENROLLMENT_PROBATION_MS,
  signSessionTokens,
  type UserDocument,
  writeSessionInTx,
} from "./session";
import { type AuthServiceDeps, drainOrScheduleAuditOutbox, resolveAuthDeps } from "./types";

const WEBAUTHN_CHALLENGE_TTL_MS = 5 * 60_000;
export const MAX_PASSKEYS_PER_USER = 10;
const MFA_CHALLENGE_MAX_ATTEMPTS = 5;

export type StoredPasskeyTransport = NonNullable<WebAuthnCredential["transports"]>[number];

export interface PasskeyDocument {
  credentialIdHash: string;
  uid: string;
  credentialId: string;
  publicKey: string; // base64url encoded COSE public key
  counter: number;
  transports: StoredPasskeyTransport[];
  deviceType: CredentialDeviceType;
  backedUp: boolean;
  name: string;
  /** Set when enrolled during a backup-code "mfa_enroll" session; blocks full step-up elevation for 24h. */
  recoveryRestrictedUntil?: string | null;
  createdAt: string;
  lastUsedAt: string;
}

interface WebAuthnChallengeTokenDoc {
  uid: string | null;
  purpose: "webauthn_challenge";
  flow: "register" | "authenticate";
  challenge: string;
  uaHash: string;
  mfaChallengeHash: string | null;
  expiresAt: string;
  usedAt: string | null;
}

export type StartPasskeyRegistrationResult =
  | {
      ok: true;
      options: PublicKeyCredentialCreationOptionsJSON;
      signedChallengeCookie: string;
    }
  | {
      ok: false;
      status: 409 | 429;
      code: "PASSKEY_LIMIT_REACHED" | "RATE_LIMITED";
      retryAfterSeconds?: number;
    };

export async function startPasskeyRegistration(
  user: { uid: string; email: string; displayName: string },
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<StartPasskeyRegistrationResult> {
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

  const existingSnap = await deps.db.collection("passkeys").where("uid", "==", user.uid).get();
  if (existingSnap.size >= MAX_PASSKEYS_PER_USER) {
    return { ok: false, status: 409, code: "PASSKEY_LIMIT_REACHED" };
  }
  const excludeCredentials = existingSnap.docs.map((doc) => {
    const p = doc.data() as PasskeyDocument;
    return { id: p.credentialId, transports: p.transports };
  });

  const options = await generateRegistrationOptions({
    rpName: deps.webauthnRpName,
    rpID: deps.webauthnRpId,
    userID: Buffer.from(user.uid, "utf8"),
    userName: user.email,
    userDisplayName: user.displayName,
    attestationType: "none",
    authenticatorSelection: {
      residentKey: "preferred",
      userVerification: "required",
    },
    excludeCredentials,
  });

  const challengeId = generateOpaqueToken(24);
  const challengeDocHash = hashTokenSha256(challengeId);
  const nowMs = deps.now();
  const challengeExpMs = nowMs + WEBAUTHN_CHALLENGE_TTL_MS;

  await deps.db
    .collection("auth_tokens")
    .doc(challengeDocHash)
    .create({
      uid: user.uid,
      purpose: "webauthn_challenge",
      flow: "register",
      challenge: options.challenge,
      uaHash: reqMeta.uaHash,
      mfaChallengeHash: null,
      expiresAt: new Date(challengeExpMs).toISOString(),
      ttlAt: ttlAtFromMs(challengeExpMs),
      usedAt: null,
      createdAt: new Date(nowMs).toISOString(),
    } satisfies WebAuthnChallengeTokenDoc & { createdAt: string; ttlAt: Timestamp });

  const signedChallengeCookie = signWebAuthnChallengeCookie(
    challengeId,
    deps.getWebauthnCookieKey(),
  );

  return { ok: true, options, signedChallengeCookie };
}

export type FinishPasskeyRegistrationResult =
  | {
      ok: true;
      credentialIdHash: string;
      backupCodes: string[] | null;
      tokens?: IssuedSessionTokens;
      alertOutboxId: string;
    }
  | {
      ok: false;
      status: 400 | 401 | 409 | 429;
      code:
        | "INVALID_CHALLENGE"
        | "PASSKEY_VERIFICATION_FAILED"
        | "PASSKEY_ALREADY_REGISTERED"
        | "PASSKEY_LIMIT_REACHED"
        | "RATE_LIMITED";
      retryAfterSeconds?: number;
    };

export async function finishPasskeyRegistration(
  input: {
    uid: string;
    signedChallengeCookie: string | undefined;
    response: RegistrationResponseJSON;
    name: string;
    issueSession: boolean;
    expectedSessionVersion?: number;
    recoveryEnrollment?: boolean;
  },
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
  verifyImpl: typeof verifyRegistrationResponse = verifyRegistrationResponse,
): Promise<FinishPasskeyRegistrationResult> {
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
  const challengeId = verifyWebAuthnChallengeCookie(
    input.signedChallengeCookie,
    deps.getWebauthnCookieKey(),
  );
  if (!challengeId) {
    return { ok: false, status: 400, code: "INVALID_CHALLENGE" };
  }

  const nowMs = deps.now();
  const nowIso = new Date(nowMs).toISOString();
  const challengeRef = deps.db.collection("auth_tokens").doc(hashTokenSha256(challengeId));

  // Atomically consume single-use challenge before verification
  const expectedChallenge = await deps.db.runTransaction(async (tx) => {
    const snap = await tx.get(challengeRef);
    if (!snap.exists) {
      return null;
    }
    const data = snap.data() as WebAuthnChallengeTokenDoc;
    const expMs = Date.parse(data.expiresAt);
    if (
      data.purpose !== "webauthn_challenge" ||
      data.flow !== "register" ||
      data.uid !== input.uid ||
      data.usedAt !== null ||
      !Number.isFinite(expMs) ||
      expMs <= nowMs ||
      !timingSafeEqualHex(data.uaHash, reqMeta.uaHash)
    ) {
      return null;
    }
    tx.update(challengeRef, { usedAt: nowIso });
    return data.challenge;
  });

  if (!expectedChallenge) {
    return { ok: false, status: 400, code: "INVALID_CHALLENGE" };
  }

  let verifiedRes: VerifiedRegistrationResponse;
  try {
    verifiedRes = await verifyImpl({
      response: input.response,
      expectedChallenge,
      expectedOrigin: new URL(deps.appBaseUrl).origin,
      expectedRPID: deps.webauthnRpId,
      requireUserPresence: true,
      requireUserVerification: true,
    });
  } catch {
    return { ok: false, status: 400, code: "PASSKEY_VERIFICATION_FAILED" };
  }

  if (!verifiedRes.verified || !verifiedRes.registrationInfo) {
    return { ok: false, status: 400, code: "PASSKEY_VERIFICATION_FAILED" };
  }

  const { credential, credentialDeviceType, credentialBackedUp } = verifiedRes.registrationInfo;
  const credentialIdHash = hashTokenSha256(credential.id);
  // EX-J: Strip ASCII control characters and Unicode bidi/format characters from passkey display names
  const safeName =
    input.name
      .replace(/\p{Cc}|\p{Cf}/gu, "")
      .trim()
      .slice(0, 64) || "Security Passkey";
  const recoveryRestrictedUntil = input.recoveryEnrollment
    ? new Date(nowMs + RECOVERY_ENROLLMENT_PROBATION_MS).toISOString()
    : null;
  const passkeyDoc: PasskeyDocument = {
    credentialIdHash,
    uid: input.uid,
    credentialId: credential.id,
    publicKey: Buffer.from(credential.publicKey).toString("base64url"),
    counter: credential.counter,
    transports: credential.transports ?? [],
    deviceType: credentialDeviceType,
    backedUp: credentialBackedUp,
    name: safeName,
    ...(recoveryRestrictedUntil ? { recoveryRestrictedUntil } : {}),
    createdAt: nowIso,
    lastUsedAt: nowIso,
  };

  const userRef = deps.db.collection("users").doc(input.uid);
  const preUserSnap = await userRef.get();
  if (!preUserSnap.exists) {
    return { ok: false, status: 400, code: "INVALID_CHALLENGE" };
  }
  const preUser = preUserSnap.data() as UserDocument;
  if (preUser.status !== "active" || !preUser.emailVerified) {
    return { ok: false, status: 400, code: "INVALID_CHALLENGE" };
  }
  if (
    input.expectedSessionVersion !== undefined &&
    preUser.sessionVersion !== input.expectedSessionVersion
  ) {
    return { ok: false, status: 401, code: "INVALID_CHALLENGE" };
  }
  if (input.issueSession && preUser.mfaEnabled) {
    return { ok: false, status: 401, code: "INVALID_CHALLENGE" };
  }

  // OPUS-20 & OPUS-15: Pre-encrypt alert email and prepare session secrets BEFORE Firestore tx
  const preparedAlertEmail = await prepareEncryptedEmail(deps.kms, {
    toEmail: preUser.email,
    template: "mfa_changed_alert",
    locale: preUser.locale ?? "en",
    payload: { displayName: preUser.displayName },
  });
  const sessionSecrets = input.issueSession ? prepareSessionSecrets(deps.refreshMacKey) : null;

  type RegTxOut =
    | {
        ok: true;
        user: UserDocument;
        alertOutboxId: string;
        auditOutboxId: string;
        backupCodes: string[] | null;
      }
    | {
        ok: false;
        status: 400 | 401 | 409;
        code: "INVALID_CHALLENGE" | "PASSKEY_LIMIT_REACHED";
      };

  let txOut: RegTxOut;

  try {
    txOut = await deps.db.runTransaction(async (tx): Promise<RegTxOut> => {
      const userPasskeysQuery = deps.db.collection("passkeys").where("uid", "==", input.uid);
      const [userSnap, userPasskeysSnap] = await Promise.all([
        tx.get(userRef),
        tx.get(userPasskeysQuery),
      ]);
      if (!userSnap.exists) {
        return { ok: false, status: 400, code: "INVALID_CHALLENGE" };
      }
      const user = userSnap.data() as UserDocument;
      if (user.status !== "active" || !user.emailVerified) {
        return { ok: false, status: 400, code: "INVALID_CHALLENGE" };
      }
      // SD-11 / M10f: Re-check sessionVersion inside tx so concurrent password reset aborts enrollment
      if (
        input.expectedSessionVersion !== undefined &&
        user.sessionVersion !== input.expectedSessionVersion
      ) {
        return { ok: false, status: 401, code: "INVALID_CHALLENGE" };
      }
      // P2-01: Pre-MFA setup flow cannot enroll/issue session once mfaEnabled is already true
      if (input.issueSession && user.mfaEnabled) {
        return { ok: false, status: 401, code: "INVALID_CHALLENGE" };
      }
      if (userPasskeysSnap.size >= MAX_PASSKEYS_PER_USER) {
        return { ok: false, status: 409, code: "PASSKEY_LIMIT_REACHED" };
      }

      tx.create(deps.db.collection("passkeys").doc(credentialIdHash), passkeyDoc);

      const userPatch: Record<string, unknown> = {
        mfaEnabled: true,
        updatedAt: nowIso,
      };
      // ADR-02 & P2-15: Return generated codes directly from tx (no outer mutable state on retry)
      let backupCodes: string[] | null = null;
      if (!user.backupCodeHashes || user.backupCodeHashes.length === 0) {
        const codes = generateBackupCodes(user.uid, deps.getBackupCodeKey());
        backupCodes = codes.plaintextCodes;
        userPatch.backupCodeHashes = codes.hashedCodes;
      }

      tx.update(userRef, userPatch);

      if (sessionSecrets) {
        writeSessionInTx(
          tx,
          deps.db,
          {
            uid: user.uid,
            role: user.role,
            sessionVersion: user.sessionVersion,
            uaHash: reqMeta.uaHash,
            ipHash: reqMeta.ipHash,
            userAgentSummary: reqMeta.userAgentSummary,
            mfaMethod: "passkey",
          },
          sessionSecrets,
          nowMs,
        );
      }

      const alertOutboxId = enqueuePreparedEmailInTransaction(
        tx,
        deps.db,
        preparedAlertEmail,
        nowMs,
      );
      const auditOutboxId = enqueueAuditOutboxInTransaction(
        tx,
        deps.db,
        {
          eventType: "auth.mfa.passkey_registered",
          actorUid: user.uid,
          targetType: "passkey",
          targetId: credentialIdHash,
          outcome: "success",
          ipHash: reqMeta.ipHash,
          userAgentSummary: reqMeta.userAgentSummary,
          requestId: reqMeta.requestId,
          metadata: {
            deviceType: credentialDeviceType,
            backedUp: credentialBackedUp,
            ...(recoveryRestrictedUntil ? { recoveryEnrollment: true } : {}),
          },
        },
        nowMs,
      );

      return { ok: true, user, alertOutboxId, auditOutboxId, backupCodes };
    });
  } catch (err) {
    if (isFirestoreAlreadyExistsError(err)) {
      return { ok: false, status: 409, code: "PASSKEY_ALREADY_REGISTERED" };
    }
    throw err;
  }

  if (!txOut.ok) {
    return { ok: false, status: txOut.status, code: txOut.code };
  }

  let tokens: IssuedSessionTokens | undefined;
  if (sessionSecrets) {
    tokens = await signSessionTokens(
      sessionSecrets,
      {
        uid: txOut.user.uid,
        role: txOut.user.role,
        sessionVersion: txOut.user.sessionVersion,
        uaHash: reqMeta.uaHash,
      },
      {
        jwtSecretHex: deps.jwtSecretHex,
        csrfSecretHex: deps.csrfSecretHex,
        deviceKey: deps.deviceKey,
        nowMs: deps.now(),
      },
    );
  }

  await drainOrScheduleAuditOutbox(txOut.auditOutboxId, deps);

  return {
    ok: true,
    credentialIdHash,
    backupCodes: txOut.backupCodes,
    tokens,
    alertOutboxId: txOut.alertOutboxId,
  };
}

export type StartPasskeyAuthResult =
  | {
      ok: true;
      options: PublicKeyCredentialRequestOptionsJSON;
      signedChallengeCookie: string;
    }
  | {
      ok: false;
      status: 401 | 429;
      code: "INVALID_CHALLENGE" | "RATE_LIMITED";
      retryAfterSeconds?: number;
    };

export async function startPasskeyAuthentication(
  input: { mfaChallengeToken?: string },
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<StartPasskeyAuthResult> {
  const deps = resolveAuthDeps(rawDeps);
  const rl = await deps.rateLimiter.consume(
    "passkeyOptionsIp",
    reqMeta.ip64,
    ROUTE_RATE_LIMITS.passkeyOptionsIp,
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
  let boundUid: string | null = null;
  let mfaChallengeHash: string | null = null;
  let allowCredentials: Array<{ id: string; transports?: StoredPasskeyTransport[] }> = [];

  if (input.mfaChallengeToken !== undefined) {
    const trimmed = input.mfaChallengeToken.trim();
    if (trimmed.length < 16 || trimmed.length > 256) {
      return { ok: false, status: 401, code: "INVALID_CHALLENGE" };
    }
    const chHash = hashTokenSha256(trimmed);
    const snap = await deps.db.collection("mfa_challenges").doc(chHash).get();
    if (!snap.exists) {
      return { ok: false, status: 401, code: "INVALID_CHALLENGE" };
    }
    const ch = snap.data() as {
      uid: string;
      sessionVersion?: number;
      uaHash: string;
      attempts?: number;
      expiresAt: string;
      consumedAt: string | null;
    };
    const chExpMs = Date.parse(ch.expiresAt);
    if (
      ch.consumedAt !== null ||
      (ch.attempts ?? 0) >= MFA_CHALLENGE_MAX_ATTEMPTS ||
      !Number.isFinite(chExpMs) ||
      chExpMs <= nowMs ||
      !timingSafeEqualHex(ch.uaHash, reqMeta.uaHash)
    ) {
      return { ok: false, status: 401, code: "INVALID_CHALLENGE" };
    }
    // DG-L3: Verify account state and sessionVersion before exposing allowCredentials or writing webauthn_challenge
    const userSnap = await deps.db.collection("users").doc(ch.uid).get();
    if (!userSnap.exists) {
      return { ok: false, status: 401, code: "INVALID_CHALLENGE" };
    }
    const chUser = userSnap.data() as UserDocument;
    if (
      chUser.status !== "active" ||
      !chUser.emailVerified ||
      !chUser.mfaEnabled ||
      (ch.sessionVersion !== undefined && chUser.sessionVersion !== ch.sessionVersion)
    ) {
      return { ok: false, status: 401, code: "INVALID_CHALLENGE" };
    }
    boundUid = ch.uid;
    mfaChallengeHash = chHash;
    const passkeySnap = await deps.db.collection("passkeys").where("uid", "==", ch.uid).get();
    allowCredentials = passkeySnap.docs.map((doc) => {
      const p = doc.data() as PasskeyDocument;
      return { id: p.credentialId, transports: p.transports };
    });
  }

  const options = await generateAuthenticationOptions({
    rpID: deps.webauthnRpId,
    userVerification: "required",
    allowCredentials,
  });

  // OPUS-08 / M7: Discoverable passwordless options use a stateless AES-256-GCM sealed cookie (0 Firestore writes!)
  if (mfaChallengeHash === null) {
    const sealedCookie = sealWebAuthnChallengeCookie(
      {
        challenge: options.challenge,
        uaHash: reqMeta.uaHash,
        expMs: nowMs + WEBAUTHN_CHALLENGE_TTL_MS,
        flow: "authenticate",
      },
      deps.getWebauthnSealKey(),
    );
    return { ok: true, options, signedChallengeCookie: sealedCookie };
  }

  const challengeId = generateOpaqueToken(24);
  const challengeDocHash = hashTokenSha256(challengeId);
  const challengeExpMs = nowMs + WEBAUTHN_CHALLENGE_TTL_MS;

  await deps.db
    .collection("auth_tokens")
    .doc(challengeDocHash)
    .create({
      uid: boundUid,
      purpose: "webauthn_challenge",
      flow: "authenticate",
      challenge: options.challenge,
      uaHash: reqMeta.uaHash,
      mfaChallengeHash,
      expiresAt: new Date(challengeExpMs).toISOString(),
      ttlAt: ttlAtFromMs(challengeExpMs),
      usedAt: null,
      createdAt: new Date(nowMs).toISOString(),
    } satisfies WebAuthnChallengeTokenDoc & { createdAt: string; ttlAt: Timestamp });

  const signedChallengeCookie = signWebAuthnChallengeCookie(
    challengeId,
    deps.getWebauthnCookieKey(),
  );

  return { ok: true, options, signedChallengeCookie };
}

export type FinishPasskeyAuthResult =
  | { ok: true; tokens: IssuedSessionTokens }
  | {
      ok: false;
      status: 401 | 429;
      code:
        | "INVALID_CHALLENGE"
        | "PASSKEY_VERIFICATION_FAILED"
        | "PASSKEY_COUNTER_ANOMALY"
        | "RATE_LIMITED";
      retryAfterSeconds?: number;
    };

export async function finishPasskeyAuthentication(
  input: {
    signedChallengeCookie: string | undefined;
    response: AuthenticationResponseJSON;
  },
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
  verifyImpl: typeof verifyAuthenticationResponse = verifyAuthenticationResponse,
): Promise<FinishPasskeyAuthResult> {
  const deps = resolveAuthDeps(rawDeps);

  // OPUS-09 / M7: Separate NAT-friendly ceiling for passkey auth verification
  const rl = await deps.rateLimiter.consume(
    "passkeyVerifyIp",
    reqMeta.ip64,
    ROUTE_RATE_LIMITS.passkeyVerifyIp,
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

  let consumed: {
    challenge: string;
    boundUid: string | null;
    mfaChallengeHash: string | null;
    statelessExpMs: number | null;
  } | null = null;

  // OPUS-08 / M7: Discoverable stateless sealed cookie path (0 Firestore writes until signature verifies!)
  if (input.signedChallengeCookie?.startsWith(WEBAUTHN_SEAL_COOKIE_PREFIX)) {
    const sealed = unsealWebAuthnChallengeCookie(
      input.signedChallengeCookie,
      deps.getWebauthnSealKey(),
      nowMs,
    );
    if (!sealed || !timingSafeEqualHex(sealed.uaHash, reqMeta.uaHash)) {
      return { ok: false, status: 401, code: "INVALID_CHALLENGE" };
    }
    consumed = {
      challenge: sealed.challenge,
      boundUid: null,
      mfaChallengeHash: null,
      statelessExpMs: sealed.expMs,
    };
  } else {
    const challengeId = verifyWebAuthnChallengeCookie(
      input.signedChallengeCookie,
      deps.getWebauthnCookieKey(),
    );
    if (!challengeId) {
      return { ok: false, status: 401, code: "INVALID_CHALLENGE" };
    }

    const challengeRef = deps.db.collection("auth_tokens").doc(hashTokenSha256(challengeId));
    const txConsumed = await deps.db.runTransaction(async (tx) => {
      const snap = await tx.get(challengeRef);
      if (!snap.exists) {
        return null;
      }
      const data = snap.data() as WebAuthnChallengeTokenDoc;
      const expMs = Date.parse(data.expiresAt);
      if (
        data.purpose !== "webauthn_challenge" ||
        data.flow !== "authenticate" ||
        data.usedAt !== null ||
        !Number.isFinite(expMs) ||
        expMs <= nowMs ||
        !timingSafeEqualHex(data.uaHash, reqMeta.uaHash)
      ) {
        return null;
      }
      tx.update(challengeRef, { usedAt: nowIso });
      return {
        challenge: data.challenge,
        boundUid: data.uid,
        mfaChallengeHash: data.mfaChallengeHash,
        statelessExpMs: null,
      };
    });
    consumed = txConsumed;
  }

  if (!consumed) {
    return { ok: false, status: 401, code: "INVALID_CHALLENGE" };
  }

  const credentialIdHash = hashTokenSha256(input.response.id);
  const passkeyRef = deps.db.collection("passkeys").doc(credentialIdHash);
  const passkeySnap = await passkeyRef.get();
  if (!passkeySnap.exists) {
    return { ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" };
  }
  const passkey = passkeySnap.data() as PasskeyDocument;

  if (consumed.boundUid !== null && passkey.uid !== consumed.boundUid) {
    return { ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" };
  }

  const userSnap = await deps.db.collection("users").doc(passkey.uid).get();
  if (!userSnap.exists) {
    return { ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" };
  }
  const user = userSnap.data() as UserDocument;
  if (user.status !== "active" || !user.emailVerified || !user.mfaEnabled) {
    return { ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" };
  }
  // DG-M5: Only check pre-signature MFA lockout when caller already proved password (boundUid !== null).
  // For discoverable passwordless flow, enforce lockout strictly AFTER WebAuthn signature verification inside tx.
  if (consumed.boundUid !== null && user.mfaLockedUntil) {
    const lockMs = Date.parse(user.mfaLockedUntil);
    if (Number.isFinite(lockMs) && lockMs > nowMs) {
      return {
        ok: false,
        status: 429,
        code: "RATE_LIMITED",
        retryAfterSeconds: Math.max(1, Math.ceil((lockMs - nowMs) / 1000)),
      };
    }
  }

  let verifiedRes: VerifiedAuthenticationResponse;
  try {
    // P2-04: Pass counter: 0 so @simplewebauthn/server ALWAYS executes cryptographic signature
    // verification before our atomic Firestore transaction enforces monotonic counter progression
    // (eliminates both unreachable anomaly audit code and forged-signature anomaly log spoofing).
    verifiedRes = await verifyImpl({
      response: input.response,
      expectedChallenge: consumed.challenge,
      expectedOrigin: new URL(deps.appBaseUrl).origin,
      expectedRPID: deps.webauthnRpId,
      requireUserVerification: true,
      credential: {
        id: passkey.credentialId,
        publicKey: new Uint8Array(Buffer.from(passkey.publicKey, "base64url")),
        counter: 0,
        transports: passkey.transports,
      },
    });
  } catch {
    return { ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" };
  }

  if (!verifiedRes.verified) {
    return { ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" };
  }

  const { newCounter, credentialDeviceType, credentialBackedUp } = verifiedRes.authenticationInfo;
  const userRef = deps.db.collection("users").doc(passkey.uid);
  const mfaChRef = consumed.mfaChallengeHash
    ? deps.db.collection("mfa_challenges").doc(consumed.mfaChallengeHash)
    : null;

  const sessionSecrets = prepareSessionSecrets(deps.refreshMacKey);

  type CommitAuthResult =
    | { ok: true; user: UserDocument; auditOutboxId: string }
    | { ok: false; kind: "failed" | "replayed_challenge" }
    | { ok: false; kind: "locked"; retryAfterSeconds: number }
    | {
        ok: false;
        kind: "counter_anomaly";
        uid: string;
        storedCounter: number;
        auditOutboxId: string;
      };

  const statelessUsedRef =
    consumed.statelessExpMs !== null
      ? deps.db
          .collection("auth_tokens")
          .doc(hashTokenSha256(`webauthn-used:v1:${consumed.challenge}`))
      : null;

  let commitRes: CommitAuthResult;
  try {
    commitRes = await deps.db.runTransaction(async (tx): Promise<CommitAuthResult> => {
      const [freshPkSnap, freshUserSnap, freshMfaChSnap, freshStatelessUsedSnap] =
        await Promise.all([
          tx.get(passkeyRef),
          tx.get(userRef),
          mfaChRef ? tx.get(mfaChRef) : Promise.resolve(null),
          statelessUsedRef ? tx.get(statelessUsedRef) : Promise.resolve(null),
        ]);

      // DG-M7: Reject replayed stateless challenges BEFORE counter comparison to prevent false counter_anomaly alerts
      if (freshStatelessUsedSnap?.exists) {
        return { ok: false, kind: "replayed_challenge" };
      }

      if (!freshPkSnap.exists || !freshUserSnap.exists) {
        return { ok: false, kind: "failed" };
      }
      const freshPk = freshPkSnap.data() as PasskeyDocument;
      const freshUser = freshUserSnap.data() as UserDocument;
      if (
        freshUser.status !== "active" ||
        !freshUser.emailVerified ||
        !freshUser.mfaEnabled ||
        (consumed.boundUid !== null && freshPk.uid !== consumed.boundUid)
      ) {
        return { ok: false, kind: "failed" };
      }
      if (freshUser.mfaLockedUntil) {
        const lockMs = Date.parse(freshUser.mfaLockedUntil);
        if (Number.isFinite(lockMs) && lockMs > nowMs) {
          return {
            ok: false,
            kind: "locked",
            retryAfterSeconds: Math.max(1, Math.ceil((lockMs - nowMs) / 1000)),
          };
        }
      }

      if (mfaChRef) {
        if (!freshMfaChSnap?.exists) {
          return { ok: false, kind: "failed" };
        }
        const mfaCh = freshMfaChSnap.data() as {
          uid: string;
          sessionVersion?: number;
          attempts?: number;
          expiresAt: string;
          consumedAt: string | null;
        };
        const chExpMs = Date.parse(mfaCh.expiresAt);
        if (
          mfaCh.uid !== freshUser.uid ||
          mfaCh.consumedAt !== null ||
          (mfaCh.attempts ?? 0) >= MFA_CHALLENGE_MAX_ATTEMPTS ||
          !Number.isFinite(chExpMs) ||
          chExpMs <= nowMs ||
          (mfaCh.sessionVersion !== undefined && freshUser.sessionVersion !== mfaCh.sessionVersion)
        ) {
          return { ok: false, kind: "failed" };
        }
      }

      // ADR-02 & P2-04: Synced passkeys legitimately stay at counter === 0; reject regression only for hardware counters > 0
      if (freshPk.counter > 0 && newCounter <= freshPk.counter) {
        const auditOutboxId = enqueueAuditOutboxInTransaction(
          tx,
          deps.db,
          {
            eventType: "auth.mfa.passkey_counter_anomaly",
            actorUid: freshUser.uid,
            targetType: "passkey",
            targetId: credentialIdHash,
            outcome: "denied",
            ipHash: reqMeta.ipHash,
            userAgentSummary: reqMeta.userAgentSummary,
            requestId: reqMeta.requestId,
            metadata: { storedCounter: freshPk.counter, reportedCounter: newCounter },
          },
          nowMs,
        );
        return {
          ok: false,
          kind: "counter_anomaly",
          uid: freshUser.uid,
          storedCounter: freshPk.counter,
          auditOutboxId,
        };
      }

      // OPUS-08 / M7 / Info-5: Atomically record single-use consumption (+5m TTL skew cushion) AFTER checks pass
      if (statelessUsedRef && consumed.statelessExpMs !== null) {
        tx.create(statelessUsedRef, {
          uid: freshUser.uid,
          purpose: "webauthn_used",
          expiresAt: new Date(consumed.statelessExpMs).toISOString(),
          ttlAt: ttlAtFromMs(consumed.statelessExpMs + 5 * 60_000),
          usedAt: nowIso,
          createdAt: nowIso,
        });
      }

      tx.update(passkeyRef, {
        counter: newCounter,
        deviceType: credentialDeviceType,
        backedUp: credentialBackedUp,
        lastUsedAt: nowIso,
      });
      if ((freshUser.mfaFailedCount ?? 0) > 0 || freshUser.mfaLockedUntil) {
        tx.update(userRef, {
          mfaFailedCount: 0,
          mfaLockedUntil: null,
          updatedAt: nowIso,
        });
      }
      if (mfaChRef) {
        tx.update(mfaChRef, { consumedAt: nowIso });
      }
      const isProbationPasskey = isRecoveryProbationActive(freshPk.recoveryRestrictedUntil, nowMs);
      writeSessionInTx(
        tx,
        deps.db,
        {
          uid: freshUser.uid,
          role: freshUser.role,
          sessionVersion: freshUser.sessionVersion,
          uaHash: reqMeta.uaHash,
          ipHash: reqMeta.ipHash,
          userAgentSummary: reqMeta.userAgentSummary,
          mfaMethod: "passkey",
          stepUpScope: isProbationPasskey ? "mfa_enroll" : "full",
        },
        sessionSecrets,
        nowMs,
      );
      const auditOutboxId = enqueueAuditOutboxInTransaction(
        tx,
        deps.db,
        {
          eventType: "auth.mfa.passkey_verified",
          actorUid: freshUser.uid,
          targetType: "session",
          targetId: sessionSecrets.sid,
          outcome: "success",
          ipHash: reqMeta.ipHash,
          userAgentSummary: reqMeta.userAgentSummary,
          requestId: reqMeta.requestId,
          metadata: { credentialIdHash, familyId: sessionSecrets.familyId },
        },
        nowMs,
      );
      return { ok: true, user: freshUser, auditOutboxId };
    });
  } catch (err) {
    if (statelessUsedRef && isFirestoreAlreadyExistsError(err)) {
      commitRes = { ok: false, kind: "replayed_challenge" };
    } else {
      throw err;
    }
  }

  if (!commitRes.ok) {
    if (commitRes.kind === "replayed_challenge") {
      return { ok: false, status: 401, code: "INVALID_CHALLENGE" };
    }
    if (commitRes.kind === "locked") {
      return {
        ok: false,
        status: 429,
        code: "RATE_LIMITED",
        retryAfterSeconds: commitRes.retryAfterSeconds,
      };
    }
    if (commitRes.kind === "counter_anomaly") {
      await drainOrScheduleAuditOutbox(commitRes.auditOutboxId, deps);
      return { ok: false, status: 401, code: "PASSKEY_COUNTER_ANOMALY" };
    }
    return { ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" };
  }

  const tokens = await signSessionTokens(
    sessionSecrets,
    {
      uid: commitRes.user.uid,
      role: commitRes.user.role,
      sessionVersion: commitRes.user.sessionVersion,
      uaHash: reqMeta.uaHash,
    },
    {
      jwtSecretHex: deps.jwtSecretHex,
      csrfSecretHex: deps.csrfSecretHex,
      deviceKey: deps.deviceKey,
      nowMs: deps.now(),
    },
  );

  await drainOrScheduleAuditOutbox(commitRes.auditOutboxId, deps);

  return { ok: true, tokens };
}
