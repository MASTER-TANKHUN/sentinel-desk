import "server-only";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import type { Firestore, Transaction } from "firebase-admin/firestore";
import { Resend } from "resend";
import { getServerEnv } from "@/env";
import { getAdminDb, ttlAtFromMs } from "@/server/firebase/admin";
import {
  buildOutboxAad,
  decryptEnvelope,
  type EnvelopeCiphertext,
  encryptEnvelope,
} from "@/server/security/envelope";
import type { KmsProvider } from "@/server/security/kms";
import { getSecurityLogger } from "@/server/security/logger";
import { getKmsProvider } from "@/server/security/runtime";
import { escapeHtml } from "@/server/security/safe-markdown";

export type AuthEmailTemplate =
  | "verify_email"
  | "reset_password"
  | "password_changed_alert"
  | "mfa_changed_alert"
  | "mfa_locked_alert"
  | "change_email_confirm"
  | "email_changed_alert"
  | "mfa_disable_confirm"
  | "account_deleted_alert";

export type MailLocale = "en" | "th";

export interface EnqueueEmailInput {
  toEmail: string;
  template: AuthEmailTemplate;
  locale: MailLocale;
  payload: Record<string, string>;
}

export interface RenderedEmailMessage {
  outboxId: string;
  toEmail: string;
  fromEmail: string;
  template: AuthEmailTemplate;
  locale: MailLocale;
  subject: string;
  html: string;
  text: string;
  payload: Record<string, string>;
  createdAt: string;
}

export interface MailTransport {
  send(message: RenderedEmailMessage): Promise<void>;
}

export class LocalOutboxMailTransport implements MailTransport {
  private readonly filePath: string;

  constructor(filePath = path.resolve(process.cwd(), ".local-mail", "outbox.jsonl")) {
    this.filePath = filePath;
  }

  async send(message: RenderedEmailMessage): Promise<void> {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- server-configured local outbox file path outside webroot
    await fs.mkdir(path.dirname(this.filePath), { recursive: true });
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- server-configured local outbox file path outside webroot
    await fs.appendFile(this.filePath, `${JSON.stringify(message)}\n`, "utf8");
  }
}

export class ResendMailTransport implements MailTransport {
  private readonly client: Resend;

  constructor(apiKey: string) {
    this.client = new Resend(apiKey);
  }

  async send(message: RenderedEmailMessage): Promise<void> {
    const res = await this.client.emails.send(
      {
        from: message.fromEmail,
        to: message.toEmail,
        subject: message.subject,
        html: message.html,
        text: message.text,
      },
      {
        idempotencyKey: message.outboxId,
        signal: AbortSignal.timeout(10_000),
      },
    );
    if (res.error) {
      throw new Error(`Resend delivery error: ${res.error.message}`);
    }
  }
}

export function renderAuthEmailTemplate(
  template: AuthEmailTemplate,
  locale: MailLocale,
  payload: Record<string, string>,
): { subject: string; html: string; text: string } {
  const safeName = escapeHtml(payload.displayName ?? "Operator");
  const rawUrl = payload.verifyUrl ?? payload.resetUrl ?? payload.confirmUrl ?? "";
  const safeUrl = escapeHtml(rawUrl);
  const rawRevertUrl = payload.revertUrl ?? "";
  const safeRevertUrl = escapeHtml(rawRevertUrl);

  if (locale === "th") {
    switch (template) {
      case "verify_email":
        return {
          subject: "SentinelDesk — ยืนยันอีเมลสำหรับบัญชีของคุณ",
          html: `<p>กรุณายืนยันอีเมลภายใน 24 ชั่วโมงผ่านลิงก์ด้านล่าง:</p><p><a href="${safeUrl}">${safeUrl}</a></p><p>หากคุณไม่ได้สมัครบัญชีนี้ สามารถละเว้นอีเมลนี้ได้อย่างปลอดภัย</p>`,
          text: `ยืนยันอีเมลของคุณ: ${rawUrl}\nหากคุณไม่ได้สมัครบัญชีนี้ สามารถละเว้นอีเมลนี้ได้อย่างปลอดภัย`,
        };
      case "reset_password":
        return {
          subject: "SentinelDesk — คำขอตั้งรหัสผ่านใหม่",
          html: `<p>มีคำขอตั้งรหัสผ่านใหม่ ลิงก์นี้ใช้ได้ครั้งเดียวภายใน 30 นาที:</p><p><a href="${safeUrl}">${safeUrl}</a></p>`,
          text: `ตั้งรหัสผ่านใหม่ (ใช้ได้ครั้งเดียวภายใน 30 นาที): ${rawUrl}`,
        };
      case "password_changed_alert":
        return {
          subject: "SentinelDesk — แจ้งเตือนการเปลี่ยนรหัสผ่าน",
          html: `<p>สวัสดี ${safeName}</p><p>รหัสผ่านบัญชีของคุณถูกเปลี่ยนและตัดการเชื่อมต่อทุกอุปกรณ์แล้ว</p>`,
          text: `รหัสผ่านบัญชี SentinelDesk ของคุณถูกเปลี่ยนและตัดการเชื่อมต่อทุกอุปกรณ์แล้ว`,
        };
      case "mfa_changed_alert":
        return {
          subject: "SentinelDesk — แจ้งเตือนการเปลี่ยนแปลง MFA",
          html: `<p>สวัสดี ${safeName}</p><p>มีการเปลี่ยนแปลงการตั้งค่าการยืนยันตัวตนหลายปัจจัยบนบัญชีของคุณ</p>`,
          text: `มีการเปลี่ยนแปลงการตั้งค่าการยืนยันตัวตนหลายปัจจัยบนบัญชี SentinelDesk ของคุณ`,
        };
      case "mfa_locked_alert":
        return {
          subject: "SentinelDesk — แจ้งเตือนความปลอดภัย: บัญชีถูกล็อกการยืนยัน MFA ชั่วคราว",
          html: `<p>สวัสดี ${safeName}</p><p>พบความพยายามใส่รหัส MFA ผิดซ้ำหลายครั้ง ระบบจึงล็อกการยืนยัน MFA ชั่วคราว หากไม่ใช่คุณ โปรดรีเซ็ตรหัสผ่านทันที</p>`,
          text: `พบความพยายามใส่รหัส MFA ผิดซ้ำหลายครั้งบนบัญชี SentinelDesk ระบบจึงล็อกการยืนยัน MFA ชั่วคราว หากไม่ใช่คุณ โปรดรีเซ็ตรหัสผ่านทันที`,
        };
      case "change_email_confirm":
        return {
          subject: "SentinelDesk — ยืนยันการเปลี่ยนอีเมลบัญชี",
          html: `<p>มีคำขอเปลี่ยนอีเมลมาที่อีเมลนี้ ลิงก์นี้ใช้ได้ครั้งเดียวภายใน 30 นาที:</p><p><a href="${safeUrl}">${safeUrl}</a></p><p>หากคุณไม่ได้เป็นผู้ร้องขอ สามารถละเว้นอีเมลนี้ได้อย่างปลอดภัย</p>`,
          text: `ยืนยันการเปลี่ยนอีเมลบัญชี (ใช้ได้ครั้งเดียวภายใน 30 นาที): ${rawUrl}\nหากคุณไม่ได้เป็นผู้ร้องขอ สามารถละเว้นอีเมลนี้ได้อย่างปลอดภัย`,
        };
      case "email_changed_alert":
        return {
          subject: "SentinelDesk — แจ้งเตือนความปลอดภัย: อีเมลบัญชีถูกเปลี่ยนแล้ว",
          html: rawRevertUrl
            ? `<p>สวัสดี ${safeName}</p><p>อีเมลบัญชี SentinelDesk ของคุณถูกเปลี่ยนเรียบร้อยและตัดการเชื่อมต่อทุกอุปกรณ์แล้ว</p><p>หากคุณไม่ได้เป็นผู้เปลี่ยนอีเมล สามารถยกเลิกและตั้งรหัสผ่านใหม่ได้ภายใน 72 ชั่วโมงผ่านลิงก์ด้านล่าง:</p><p><a href="${safeRevertUrl}">${safeRevertUrl}</a></p>`
            : `<p>สวัสดี ${safeName}</p><p>อีเมลบัญชี SentinelDesk ของคุณถูกเปลี่ยนเรียบร้อยและตัดการเชื่อมต่อทุกอุปกรณ์แล้ว หากไม่ใช่คุณ โปรดติดต่อผู้ดูแลระบบทันที</p>`,
          text: rawRevertUrl
            ? `อีเมลบัญชี SentinelDesk ของคุณถูกเปลี่ยนเรียบร้อยและตัดการเชื่อมต่อทุกอุปกรณ์แล้ว หากไม่ใช่คุณ ยกเลิกและตั้งรหัสผ่านใหม่ภายใน 72 ชั่วโมง: ${rawRevertUrl}`
            : `อีเมลบัญชี SentinelDesk ของคุณถูกเปลี่ยนเรียบร้อยและตัดการเชื่อมต่อทุกอุปกรณ์แล้ว หากไม่ใช่คุณ โปรดติดต่อผู้ดูแลระบบทันที`,
        };
      case "mfa_disable_confirm":
        return {
          subject: "SentinelDesk — ยืนยันการปิดใช้งาน TOTP 2FA",
          html: `<p>สวัสดี ${safeName}</p><p>มีคำขอปิดใช้งาน TOTP 2FA บนบัญชีของคุณ ลิงก์นี้ใช้ได้ครั้งเดียวภายใน 30 นาที (ต้องเข้าสู่ระบบที่ยืนยัน Step-Up แล้ว):</p><p><a href="${safeUrl}">${safeUrl}</a></p>`,
          text: `ยืนยันการปิดใช้งาน TOTP 2FA (ใช้ได้ครั้งเดียวภายใน 30 นาที): ${rawUrl}`,
        };
      case "account_deleted_alert":
        return {
          subject: "SentinelDesk — ยืนยันการลบบัญชีและข้อมูลส่วนบุคคล",
          html: `<p>สวัสดี ${safeName}</p><p>บัญชี SentinelDesk และข้อมูลพื้นที่ทำงานของคุณถูกลบตามคำขอแล้ว บันทึกความปลอดภัยแบบไม่ระบุตัวตนจะยังคงถูกเก็บรักษาตามระยะเวลานโยบาย</p>`,
          text: `บัญชี SentinelDesk และข้อมูลพื้นที่ทำงานของคุณถูกลบตามคำขอแล้ว`,
        };
    }
  }

  switch (template) {
    case "verify_email":
      return {
        subject: "SentinelDesk — Verify your email address",
        html: `<p>Confirm your email within 24 hours using the link below:</p><p><a href="${safeUrl}">${safeUrl}</a></p><p>If you did not create this account, you can safely ignore this email.</p>`,
        text: `Verify your email: ${rawUrl}\nIf you did not create this account, you can safely ignore this email.`,
      };
    case "reset_password":
      return {
        subject: "SentinelDesk — Reset your password",
        html: `<p>Use this single-use link within 30 minutes to reset your password:</p><p><a href="${safeUrl}">${safeUrl}</a></p>`,
        text: `Reset your SentinelDesk password (valid 30 minutes): ${rawUrl}`,
      };
    case "password_changed_alert":
      return {
        subject: "SentinelDesk — Security alert: password changed",
        html: `<p>Hello ${safeName},</p><p>Your SentinelDesk password was changed and all active sessions were revoked.</p>`,
        text: `Your SentinelDesk password was changed and all active sessions were revoked.`,
      };
    case "mfa_changed_alert":
      return {
        subject: "SentinelDesk — Security alert: MFA updated",
        html: `<p>Hello ${safeName},</p><p>Your multi-factor authentication configuration was updated.</p>`,
        text: `Your SentinelDesk multi-factor authentication configuration was updated.`,
      };
    case "mfa_locked_alert":
      return {
        subject: "SentinelDesk — Security alert: MFA temporarily locked",
        html: `<p>Hello ${safeName},</p><p>Multiple failed multi-factor verification attempts triggered a temporary MFA lockout on your account. If this was not you, reset your password immediately.</p>`,
        text: `Multiple failed MFA verification attempts triggered a temporary MFA lockout on your SentinelDesk account. If this was not you, reset your password immediately.`,
      };
    case "change_email_confirm":
      return {
        subject: "SentinelDesk — Confirm your new email address",
        html: `<p>A request was made to change an account email to this address. Use this single-use link within 30 minutes:</p><p><a href="${safeUrl}">${safeUrl}</a></p><p>If you did not request this, you can safely ignore this email.</p>`,
        text: `Confirm your new SentinelDesk email (valid 30 minutes): ${rawUrl}\nIf you did not request this, you can safely ignore this email.`,
      };
    case "email_changed_alert":
      return {
        subject: "SentinelDesk — Security alert: account email changed",
        html: rawRevertUrl
          ? `<p>Hello ${safeName},</p><p>Your SentinelDesk account email address was changed and all active sessions were revoked.</p><p>If you did not make this change, revert it and set a new password within 72 hours using this single-use link:</p><p><a href="${safeRevertUrl}">${safeRevertUrl}</a></p>`
          : `<p>Hello ${safeName},</p><p>Your SentinelDesk account email address was changed and all active sessions were revoked. If this was not you, contact an administrator immediately.</p>`,
        text: rawRevertUrl
          ? `Your SentinelDesk account email address was changed and all active sessions were revoked. If this was not you, revert it and set a new password within 72 hours: ${rawRevertUrl}`
          : `Your SentinelDesk account email address was changed and all active sessions were revoked.`,
      };
    case "mfa_disable_confirm":
      return {
        subject: "SentinelDesk — Confirm disabling TOTP 2FA",
        html: `<p>Hello ${safeName},</p><p>Confirm disabling TOTP 2FA using this single-use link within 30 minutes (requires an active stepped-up session):</p><p><a href="${safeUrl}">${safeUrl}</a></p>`,
        text: `Confirm disabling TOTP 2FA (valid 30 minutes): ${rawUrl}`,
      };
    case "account_deleted_alert":
      return {
        subject: "SentinelDesk — Account deletion confirmed",
        html: `<p>Hello ${safeName},</p><p>Your SentinelDesk account and workspace data have been permanently deleted per your request. Pseudonymized security audit records remain retained per policy.</p>`,
        text: `Your SentinelDesk account and workspace data have been permanently deleted per your request.`,
      };
  }
}

export const OUTBOX_RETENTION_MS = 30 * 24 * 60 * 60_000;

export interface PreparedEncryptedEmail {
  outboxId: string;
  toEmail: string;
  template: AuthEmailTemplate;
  payloadEnc: EnvelopeCiphertext;
}

/**
 * OPUS-20 / B3.6: Encrypts the outbox payload via KMS BEFORE opening a Firestore transaction
 * so transaction contention retries never trigger duplicate Cloud KMS network calls.
 */
export async function prepareEncryptedEmail(
  kms: KmsProvider,
  input: EnqueueEmailInput,
): Promise<PreparedEncryptedEmail> {
  const outboxId = `mail_${crypto.randomUUID()}`;
  const aad = buildOutboxAad(outboxId);
  const payloadEnc = await encryptEnvelope(
    JSON.stringify({ locale: input.locale, payload: input.payload }),
    aad,
    kms,
  );
  return {
    outboxId,
    toEmail: input.toEmail,
    template: input.template,
    payloadEnc,
  };
}

export function enqueuePreparedEmailInTransaction(
  tx: Transaction,
  db: Firestore,
  prepared: PreparedEncryptedEmail,
  nowMs = Date.now(),
): string {
  tx.create(db.collection("email_outbox").doc(prepared.outboxId), {
    outboxId: prepared.outboxId,
    toEmail: prepared.toEmail,
    template: prepared.template,
    payloadEnc: prepared.payloadEnc,
    status: "pending",
    leaseUntil: null,
    attempts: 0,
    nextAttemptAt: new Date(nowMs).toISOString(),
    createdAt: new Date(nowMs).toISOString(),
    ttlAt: ttlAtFromMs(nowMs + OUTBOX_RETENTION_MS),
  });
  return prepared.outboxId;
}

export async function enqueueEmailInTransaction(
  tx: Transaction,
  db: Firestore,
  kms: KmsProvider,
  input: EnqueueEmailInput,
  nowMs = Date.now(),
): Promise<string> {
  const prepared = await prepareEncryptedEmail(kms, input);
  return enqueuePreparedEmailInTransaction(tx, db, prepared, nowMs);
}

interface OutboxDoc {
  outboxId: string;
  toEmail: string;
  template: AuthEmailTemplate;
  payloadEnc: EnvelopeCiphertext | null;
  status: "pending" | "sending" | "sent" | "failed" | "dead_letter";
  leaseUntil?: string | null;
  attempts: number;
  /** When this row is due: enqueue time, end of the lease while "sending", or the end of the backoff. */
  nextAttemptAt: string;
  createdAt: string;
  sentAt?: string;
}

const MINUTE_MS = 60_000;
const OUTBOX_LEASE_MS = MINUTE_MS;
const OUTBOX_MAX_BACKOFF_MS = 6 * 60 * MINUTE_MS;
const OUTBOX_SWEEP_BUDGET_MS = 45_000;

/** Retry for as long as the message is still useful to its reader, however long the provider is down. */
export const OUTBOX_RETRY_WINDOW_MS: Record<AuthEmailTemplate, number> = {
  reset_password: 30 * MINUTE_MS, // link lifetime
  verify_email: 24 * 60 * MINUTE_MS, // link lifetime
  password_changed_alert: 72 * 60 * MINUTE_MS,
  mfa_changed_alert: 72 * 60 * MINUTE_MS,
  mfa_locked_alert: 72 * 60 * MINUTE_MS,
  change_email_confirm: 30 * MINUTE_MS, // link lifetime
  email_changed_alert: 72 * 60 * MINUTE_MS,
  mfa_disable_confirm: 30 * MINUTE_MS, // link lifetime
  account_deleted_alert: 72 * 60 * MINUTE_MS,
};

function outboxBackoffMs(attempts: number): number {
  return Math.min(OUTBOX_MAX_BACKOFF_MS, MINUTE_MS * 2 ** Math.max(0, attempts - 1));
}

function getDefaultTransport(): MailTransport {
  const env = getServerEnv();
  if (env.MAILER_PROVIDER === "resend") {
    if (!env.RESEND_API_KEY) {
      throw new Error("RESEND_API_KEY is required when MAILER_PROVIDER=resend.");
    }
    return new ResendMailTransport(env.RESEND_API_KEY);
  }
  return new LocalOutboxMailTransport();
}

export interface DispatchOutboxDeps {
  db?: Firestore;
  kms?: KmsProvider;
  transport?: MailTransport;
  fromEmail?: string;
  now?: () => number;
}

export async function dispatchOutboxEntry(
  outboxId: string,
  deps: DispatchOutboxDeps = {},
): Promise<{
  status: "sent" | "already_sent" | "in_progress" | "dead_letter" | "failed" | "not_found";
}> {
  const db = deps.db ?? getAdminDb();
  const kms = deps.kms ?? getKmsProvider();
  const transport = deps.transport ?? getDefaultTransport();
  const fromEmail = deps.fromEmail ?? getServerEnv().EMAIL_FROM;
  const nowMs = (deps.now ?? (() => Date.now()))();
  const leaseUntilIso = new Date(nowMs + OUTBOX_LEASE_MS).toISOString();

  const docRef = db.collection("email_outbox").doc(outboxId);

  // P2-13: Atomic transactional claim/lease prevents concurrent duplicate sends
  type ClaimResult =
    | { kind: "claimed"; doc: OutboxDoc; attemptNumber: number }
    | { kind: "not_found" | "already_sent" | "in_progress" | "dead_letter" };

  const claim = await db.runTransaction(async (tx): Promise<ClaimResult> => {
    const snap = await tx.get(docRef);
    if (!snap.exists) {
      return { kind: "not_found" };
    }
    const data = snap.data() as OutboxDoc;
    if (data.status === "sent") {
      return { kind: "already_sent" };
    }
    if (data.status === "dead_letter") {
      return { kind: "dead_letter" };
    }
    if (data.status === "sending" && data.leaseUntil) {
      const leaseMs = Date.parse(data.leaseUntil);
      if (Number.isFinite(leaseMs) && leaseMs > nowMs) {
        return { kind: "in_progress" };
      }
    }
    if (
      !data.payloadEnc ||
      nowMs >= Date.parse(data.createdAt) + OUTBOX_RETRY_WINDOW_MS[data.template]
    ) {
      tx.update(docRef, {
        status: "dead_letter",
        leaseUntil: null,
        payloadEnc: null,
        ttlAt: ttlAtFromMs(nowMs + OUTBOX_RETENTION_MS),
      });
      return { kind: "dead_letter" };
    }

    const attemptNumber = (data.attempts ?? 0) + 1;
    tx.update(docRef, {
      status: "sending",
      leaseUntil: leaseUntilIso,
      nextAttemptAt: leaseUntilIso,
      attempts: attemptNumber,
    });
    return { kind: "claimed", doc: data, attemptNumber };
  });

  if (claim.kind !== "claimed") {
    return { status: claim.kind };
  }

  const data = claim.doc;
  const payloadEnc = data.payloadEnc;
  if (!payloadEnc) {
    return { status: "dead_letter" };
  }

  try {
    const decryptedJson = await decryptEnvelope(payloadEnc, buildOutboxAad(outboxId), kms);
    const parsed = JSON.parse(decryptedJson) as {
      locale: MailLocale;
      payload: Record<string, string>;
    };
    const rendered = renderAuthEmailTemplate(data.template, parsed.locale, parsed.payload);

    await transport.send({
      outboxId,
      toEmail: data.toEmail,
      fromEmail,
      template: data.template,
      locale: parsed.locale,
      subject: rendered.subject,
      html: rendered.html,
      text: rendered.text,
      payload: parsed.payload,
      createdAt: data.createdAt,
    });

    // Scrub sensitive encrypted verify/reset URLs once delivery completes and refresh 30d TTL
    const sentNowMs = (deps.now ?? (() => Date.now()))();
    await docRef.update({
      status: "sent",
      sentAt: new Date(sentNowMs).toISOString(),
      leaseUntil: null,
      payloadEnc: null,
      ttlAt: ttlAtFromMs(sentNowMs + OUTBOX_RETENTION_MS),
    });
    return { status: "sent" };
  } catch (err) {
    const failNowMs = (deps.now ?? (() => Date.now()))();
    const nextAttemptMs = failNowMs + outboxBackoffMs(claim.attemptNumber);
    const isTerminal =
      nextAttemptMs >= Date.parse(data.createdAt) + OUTBOX_RETRY_WINDOW_MS[data.template];
    getSecurityLogger().error(
      { err, outboxId, template: data.template, attempts: claim.attemptNumber },
      isTerminal ? "outbox_dead_letter" : "outbox_dispatch_failed",
    );
    // DG-Low-4: Guard late-worker failure update inside a transaction so an expired-lease worker
    // never reverts a row already delivered by another worker back from "sent" to "failed".
    const finalStatus = await db.runTransaction(
      async (tx): Promise<"sent" | "failed" | "dead_letter"> => {
        const snap = await tx.get(docRef);
        if (!snap.exists) {
          return isTerminal ? "dead_letter" : "failed";
        }
        const curr = snap.data() as OutboxDoc;
        if (curr.status === "sent") {
          return "sent";
        }
        if (curr.status === "dead_letter") {
          return "dead_letter";
        }
        // DG2-L5: If another worker already took over after our lease expired, never clobber its active lease
        if (curr.attempts !== claim.attemptNumber) {
          return "failed";
        }
        const nextStatus = isTerminal ? "dead_letter" : "failed";
        tx.update(docRef, {
          status: nextStatus,
          leaseUntil: null,
          nextAttemptAt: new Date(nextAttemptMs).toISOString(),
          ...(isTerminal
            ? { payloadEnc: null, ttlAt: ttlAtFromMs(failNowMs + OUTBOX_RETENTION_MS) }
            : {}),
        });
        return nextStatus;
      },
    );
    return { status: finalStatus };
  }
}

export async function sweepPendingOutbox(
  deps: DispatchOutboxDeps & { batchSize?: number; maxDurationMs?: number } = {},
): Promise<{ dispatched: number; failed: number }> {
  const db = deps.db ?? getAdminDb();
  const batchSize = deps.batchSize ?? 25;
  const now = deps.now ?? (() => Date.now());
  const budgetMs =
    deps.maxDurationMs && Number.isFinite(deps.maxDurationMs) && deps.maxDurationMs > 0
      ? deps.maxDurationMs
      : OUTBOX_SWEEP_BUDGET_MS;
  const deadline = performance.now() + budgetMs;

  let dispatched = 0;
  let failed = 0;

  while (performance.now() < deadline) {
    // OPUS-02 / M9: "sending" rows become due when their lease ends, so a crashed worker never strands one.
    // Matches firestore.indexes.json: email_outbox(status ASC, nextAttemptAt ASC)
    const snap = await db
      .collection("email_outbox")
      .where("status", "in", ["pending", "failed", "sending"])
      .where("nextAttemptAt", "<=", new Date(now()).toISOString())
      .orderBy("nextAttemptAt", "asc")
      .limit(batchSize)
      .get();

    for (const doc of snap.docs) {
      if (performance.now() >= deadline) {
        break;
      }
      const res = await dispatchOutboxEntry(doc.id, deps);
      if (res.status === "sent") {
        dispatched += 1;
      } else if (res.status === "failed" || res.status === "dead_letter") {
        failed += 1;
      }
    }
    if (snap.docs.length < batchSize) {
      break;
    }
  }

  return { dispatched, failed };
}
