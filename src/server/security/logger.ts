import "server-only";
import pino, { type DestinationStream, type Logger } from "pino";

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
  "secret",
  "wrappedDek",
  "dek",
  "privateKey",
  "apiKey",
  "authorization",
  "cookie",
  "set-cookie",
  "*.password",
  "*.passwordHash",
  "*.token",
  "*.accessToken",
  "*.refreshToken",
  "*.csrfToken",
  "*.totpSecret",
  "*.secret",
  "*.authorization",
  "*.cookie",
  "req.headers.authorization",
  "req.headers.cookie",
  "res.headers['set-cookie']",
] as const;

export function createSecurityLogger(destination?: DestinationStream): Logger {
  const options: pino.LoggerOptions = {
    level: process.env.LOG_LEVEL ?? (process.env.NODE_ENV === "test" ? "info" : "info"),
    redact: {
      paths: [...REDACTED_LOG_PATHS],
      censor: "[Redacted]",
    },
    base: {
      service: "sentineldesk",
    },
    timestamp: pino.stdTimeFunctions.isoTime,
  };

  return destination ? pino(options, destination) : pino(options);
}

let defaultLogger: Logger | null = null;

export function getSecurityLogger(): Logger {
  if (!defaultLogger) {
    defaultLogger = createSecurityLogger();
  }
  return defaultLogger;
}
