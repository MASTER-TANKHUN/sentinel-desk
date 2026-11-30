import "server-only";
import pino, { type DestinationStream, type Logger } from "pino";

const ALLOWED_LOG_LEVELS = new Set(["fatal", "error", "warn", "info", "debug", "trace", "silent"]);
const MAX_SANITIZE_DEPTH = 12;
const REDACTED_MARKER = "[Redacted]";

export const REDACTED_LOG_PATHS = [
  "password",
  "passwordHash",
  "newPassword",
  "currentPassword",
  "token",
  "accessToken",
  "refreshToken",
  "csrfToken",
  "totpSecret",
  "totpSecretEnc",
  "secret",
  "secretBase32",
  "otpauthUri",
  "plaintextCodes",
  "backupCodes",
  "restrictedEvidence",
  "restrictedEvidenceEnc",
  "payloadEnc",
  "wrappedDek",
  "dek",
  "privateKey",
  "apiKey",
  "authorization",
  "cookie",
  "set-cookie",
  "*.password",
  "*.passwordHash",
  "*.newPassword",
  "*.currentPassword",
  "*.token",
  "*.accessToken",
  "*.refreshToken",
  "*.csrfToken",
  "*.totpSecret",
  "*.secret",
  "*.wrappedDek",
  "*.privateKey",
  "*.apiKey",
  "req.headers.authorization",
  "req.headers.cookie",
  "res.headers['set-cookie']",
] as const;

const SENSITIVE_KEY_TOKENS = [
  "password",
  "token",
  "secret",
  "authorization",
  "cookie",
  "wrappeddek",
  "privatekey",
  "apikey",
  "csrf",
  "backupcode",
  "plaintextcode",
  "otpauthuri",
  "restrictedevidence",
  "payloadenc",
  "totp",
] as const;

function isSensitiveLogKey(key: string): boolean {
  const normalized = key.toLowerCase().replace(/[-_]/g, "");
  if (normalized === "dek") {
    return true;
  }
  return SENSITIVE_KEY_TOKENS.some((token) => normalized.includes(token));
}

function sanitizeLogValue(value: unknown, depth: number, seen: WeakSet<object>): unknown {
  if (value === null || value === undefined || typeof value !== "object") {
    return value;
  }
  if (depth >= MAX_SANITIZE_DEPTH) {
    return "[Truncated]";
  }
  if (seen.has(value)) {
    return "[Circular]";
  }

  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => sanitizeLogValue(item, depth + 1, seen));
    }

    if (value instanceof Date) {
      return value.toISOString();
    }

    if (value instanceof Error) {
      const out: Record<string, unknown> = {
        type: value.name,
        message: value.message,
        stack: value.stack,
      };
      if ("cause" in value && value.cause !== undefined) {
        out.cause = sanitizeLogValue(value.cause, depth + 1, seen);
      }
      for (const [k, v] of Object.entries(value)) {
        Object.defineProperty(out, k, {
          value: isSensitiveLogKey(k) ? REDACTED_MARKER : sanitizeLogValue(v, depth + 1, seen),
          enumerable: true,
          configurable: true,
          writable: true,
        });
      }
      return out;
    }

    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      Object.defineProperty(out, k, {
        value: isSensitiveLogKey(k) ? REDACTED_MARKER : sanitizeLogValue(v, depth + 1, seen),
        enumerable: true,
        configurable: true,
        writable: true,
      });
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

function resolveLogLevel(requested?: string): string {
  const candidate = (requested ?? process.env.LOG_LEVEL ?? "info").toLowerCase();
  return ALLOWED_LOG_LEVELS.has(candidate) ? candidate : "info";
}

export interface SecurityLoggerOptions {
  level?: string;
}

function installChildSanitizer(logger: Logger): Logger {
  const rawChild = logger.child;
  logger.child = function sanitizedChild<ChildCustomLevels extends string = never>(
    this: Logger,
    bindings: pino.Bindings,
    childOptions?: pino.ChildLoggerOptions<ChildCustomLevels>,
  ): Logger<ChildCustomLevels> {
    const safeBindings = sanitizeLogValue(bindings, 0, new WeakSet<object>()) as pino.Bindings;
    return Reflect.apply(rawChild, this, [safeBindings, childOptions]) as Logger<ChildCustomLevels>;
  };
  return logger;
}

export function createSecurityLogger(
  destination?: DestinationStream,
  loggerOptions?: SecurityLoggerOptions,
): Logger {
  const options: pino.LoggerOptions = {
    level: resolveLogLevel(loggerOptions?.level),
    redact: {
      paths: [...REDACTED_LOG_PATHS],
      censor: REDACTED_MARKER,
    },
    base: {
      service: "sentineldesk",
    },
    serializers: {
      err(err: unknown) {
        return sanitizeLogValue(err, 0, new WeakSet<object>());
      },
    },
    timestamp: pino.stdTimeFunctions.isoTime,
    hooks: {
      logMethod(inputArgs, method) {
        const sanitizedArgs = inputArgs.map((arg, index) => {
          if (index === 0 && arg instanceof Error) {
            return { err: sanitizeLogValue(arg, 0, new WeakSet<object>()) };
          }
          return arg !== null && typeof arg === "object"
            ? sanitizeLogValue(arg, 0, new WeakSet<object>())
            : arg;
        });
        return method.apply(this, sanitizedArgs as Parameters<typeof method>);
      },
    },
  };

  const logger = destination ? pino(options, destination) : pino(options);
  return installChildSanitizer(logger);
}

let defaultLogger: Logger | null = null;

export function getSecurityLogger(): Logger {
  if (!defaultLogger) {
    defaultLogger = createSecurityLogger();
  }
  return defaultLogger;
}
