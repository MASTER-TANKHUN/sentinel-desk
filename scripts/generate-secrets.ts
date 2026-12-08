import crypto from "node:crypto";

const keys = [
  "APP_MASTER_KEY",
  "HKDF_SALT",
  "JWT_ACCESS_SECRET",
  "CSRF_SECRET",
  "IP_HMAC_SECRET",
  "EMAIL_HMAC_SECRET",
  "CRON_SECRET",
] as const;

console.log("# SentinelDesk — Generated 256-bit CSPRNG Secrets (paste into .env.local)");
for (const name of keys) {
  const hex = crypto.randomBytes(32).toString("hex");
  console.log(`${name}=${hex}`);
}
