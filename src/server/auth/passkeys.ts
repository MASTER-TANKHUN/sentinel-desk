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
import { appendAuditLog } from "@/server/audit/log";
import { enqueueEmailInTransaction } from "@/server/mail/outbox";
import { generateBackupCodes } from "@/server/security/backup-codes";
import { timingSafeEqualHex } from "@/server/security/hkdf";
import { ROUTE_RATE_LIMITS } from "@/server/security/rate-limit";
import { signWebAuthnChallengeCookie, verifyWebAuthnChallengeCookie } from "./cookies";
import {
  generateOpaqueToken,
  hashTokenSha256,
  isFirestoreAlreadyExistsError,
  type RequestMeta,
} from "./helpers";
import { createSessionRecord, type IssuedSessionTokens, type UserDocument } from "./session";
import { type AuthServiceDeps, resolveAuthDeps } from "./types";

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
      expiresAt: new Date(nowMs + WEBAUTHN_CHALLENGE_TTL_MS).toISOString(),
      usedAt: null,
      createdAt: new Date(nowMs).toISOString(),
    } satisfies WebAuthnChallengeTokenDoc & { createdAt: string });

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
      expectedOrigin: deps.appBaseUrl,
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
  const safeName = input.name.trim().slice(0, 64) || "Security Passkey";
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
    createdAt: nowIso,
    lastUsedAt: nowIso,
  };

  type RegTxOut =
    | {
        ok: true;
        user: UserDocument;
        alertOutboxId: string;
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
      const userRef = deps.db.collection("users").doc(input.uid);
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

      const alertOutboxId = await enqueueEmailInTransaction(tx, deps.db, deps.kms, {
        toEmail: user.email,
        template: "mfa_changed_alert",
        locale: user.locale ?? "en",
        payload: { displayName: user.displayName },
      });

      return { ok: true, user, alertOutboxId, backupCodes };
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
  if (input.issueSession) {
    tokens = await createSessionRecord(
      {
        uid: txOut.user.uid,
        role: txOut.user.role,
        sessionVersion: txOut.user.sessionVersion,
        uaHash: reqMeta.uaHash,
        ipHash: reqMeta.ipHash,
        userAgentSummary: reqMeta.userAgentSummary,
        mfaMethod: "passkey",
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
      eventType: "auth.mfa.passkey_registered",
      actorUid: txOut.user.uid,
      targetType: "passkey",
      targetId: credentialIdHash,
      outcome: "success",
      ipHash: reqMeta.ipHash,
      userAgentSummary: reqMeta.userAgentSummary,
      requestId: reqMeta.requestId,
      metadata: { deviceType: credentialDeviceType, backedUp: credentialBackedUp },
    },
    {
      db: deps.db,
      signingPrivateKeyPem: deps.signingPrivateKeyPem,
      now: () => new Date(deps.now()),
    },
  );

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

  const challengeId = generateOpaqueToken(24);
  const challengeDocHash = hashTokenSha256(challengeId);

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
      expiresAt: new Date(nowMs + WEBAUTHN_CHALLENGE_TTL_MS).toISOString(),
      usedAt: null,
      createdAt: new Date(nowMs).toISOString(),
    } satisfies WebAuthnChallengeTokenDoc & { createdAt: string });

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

  const rl = await deps.rateLimiter.consume("mfaVerify", reqMeta.ip64, ROUTE_RATE_LIMITS.mfaVerify);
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
    return { ok: false, status: 401, code: "INVALID_CHALLENGE" };
  }

  const nowMs = deps.now();
  const nowIso = new Date(nowMs).toISOString();
  const challengeRef = deps.db.collection("auth_tokens").doc(hashTokenSha256(challengeId));

  const consumed = await deps.db.runTransaction(async (tx) => {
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
    };
  });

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

  let verifiedRes: VerifiedAuthenticationResponse;
  try {
    // P2-04: Pass counter: 0 so @simplewebauthn/server ALWAYS executes cryptographic signature
    // verification before our atomic Firestore transaction enforces monotonic counter progression
    // (eliminates both unreachable anomaly audit code and forged-signature anomaly log spoofing).
    verifiedRes = await verifyImpl({
      response: input.response,
      expectedChallenge: consumed.challenge,
      expectedOrigin: deps.appBaseUrl,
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

  type CommitAuthResult =
    | { ok: true; user: UserDocument }
    | { ok: false; kind: "failed" }
    | { ok: false; kind: "counter_anomaly"; uid: string; storedCounter: number };

  const commitRes = await deps.db.runTransaction(async (tx): Promise<CommitAuthResult> => {
    const [freshPkSnap, freshUserSnap, freshMfaChSnap] = await Promise.all([
      tx.get(passkeyRef),
      tx.get(userRef),
      mfaChRef ? tx.get(mfaChRef) : Promise.resolve(null),
    ]);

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
      return {
        ok: false,
        kind: "counter_anomaly",
        uid: freshUser.uid,
        storedCounter: freshPk.counter,
      };
    }

    tx.update(passkeyRef, {
      counter: newCounter,
      deviceType: credentialDeviceType,
      backedUp: credentialBackedUp,
      lastUsedAt: nowIso,
    });
    if (mfaChRef) {
      tx.update(mfaChRef, { consumedAt: nowIso });
    }
    return { ok: true, user: freshUser };
  });

  if (!commitRes.ok) {
    if (commitRes.kind === "counter_anomaly") {
      await appendAuditLog(
        {
          eventType: "auth.mfa.passkey_counter_anomaly",
          actorUid: commitRes.uid,
          targetType: "passkey",
          targetId: credentialIdHash,
          outcome: "denied",
          ipHash: reqMeta.ipHash,
          userAgentSummary: reqMeta.userAgentSummary,
          requestId: reqMeta.requestId,
          metadata: { storedCounter: commitRes.storedCounter, reportedCounter: newCounter },
        },
        {
          db: deps.db,
          signingPrivateKeyPem: deps.signingPrivateKeyPem,
          now: () => new Date(deps.now()),
        },
      );
      return { ok: false, status: 401, code: "PASSKEY_COUNTER_ANOMALY" };
    }
    return { ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" };
  }

  const tokens = await createSessionRecord(
    {
      uid: commitRes.user.uid,
      role: commitRes.user.role,
      sessionVersion: commitRes.user.sessionVersion,
      uaHash: reqMeta.uaHash,
      ipHash: reqMeta.ipHash,
      userAgentSummary: reqMeta.userAgentSummary,
      mfaMethod: "passkey",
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
      eventType: "auth.mfa.passkey_verified",
      actorUid: commitRes.user.uid,
      targetType: "session",
      targetId: tokens.sid,
      outcome: "success",
      ipHash: reqMeta.ipHash,
      userAgentSummary: reqMeta.userAgentSummary,
      requestId: reqMeta.requestId,
      metadata: { credentialIdHash, familyId: tokens.familyId },
    },
    {
      db: deps.db,
      signingPrivateKeyPem: deps.signingPrivateKeyPem,
      now: () => new Date(deps.now()),
    },
  );

  return { ok: true, tokens };
}
