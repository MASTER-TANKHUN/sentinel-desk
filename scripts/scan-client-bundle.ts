import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

// Hard CI ceiling on total modern client JS chunks (excluding <script noModule> legacy polyfill)
export const MODERN_JS_GZIP_BUDGET_KB = 190;

const FORBIDDEN_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: "Google/Firebase API Key (AIza...)", regex: /AIza[0-9A-Za-z_-]{35}/g },
  { label: "Private Key PEM", regex: /-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/g },
  { label: "NEXT_PUBLIC_FIREBASE_* leakage", regex: /NEXT_PUBLIC_FIREBASE_/g },
  { label: "firebase-admin server package", regex: /firebase-admin/g },
  { label: "@firebase/* client SDK package", regex: /@firebase\/[a-z0-9-]+/g },
  { label: "Identity Toolkit endpoint", regex: /identitytoolkit\.googleapis\.com/g },
  { label: "Secure Token endpoint", regex: /securetoken\.googleapis\.com/g },
  { label: "Firestore REST endpoint", regex: /firestore\.googleapis\.com/g },
  { label: "Cloud KMS server package", regex: /@google-cloud\/kms/g },
  { label: "Cloud KMS API endpoint", regex: /cloudkms\.googleapis\.com/g },
  { label: "Resend API key literal", regex: /\bre_[A-Za-z0-9_]{20,}\b/g },
  { label: "Personal Access Token literal (sd_live_*)", regex: /\bsd_live_[A-Za-z0-9_-]{32,}\b/g },
  {
    label: "GCP Service Account JSON marker",
    regex: /"type"\s*:\s*"service_account"|"private_key_id"\s*:/g,
  },
  {
    label: "Server env secret identifier",
    regex:
      /\b(?:APP_MASTER_KEY|HKDF_SALT|JWT_ACCESS_SECRET|CSRF_SECRET|IP_HMAC_SECRET|EMAIL_HMAC_SECRET|CRON_SECRET|HEALTH_CHECK_SECRET|GCP_KMS_KEY_RESOURCE|AUDIT_SIGNING_PRIVATE_KEY_PEM|AUDIT_ANCHOR_SERVICE_ACCOUNT_JSON|GCP_SERVICE_ACCOUNT_JSON|RESEND_API_KEY|UPSTASH_REDIS_REST_TOKEN|TURNSTILE_SECRET_KEY)\b/g,
  },
];

export function scanTextForForbiddenLeaks(text: string): string[] {
  const hits: string[] = [];
  for (const pattern of FORBIDDEN_PATTERNS) {
    pattern.regex.lastIndex = 0;
    if (pattern.regex.test(text)) {
      hits.push(pattern.label);
    }
  }
  return hits;
}

export function isForbiddenStaticAsset(filePath: string): boolean {
  return filePath.endsWith(".map");
}

function isLegacyPolyfillChunk(contentUtf8: string): boolean {
  return (
    contentUtf8.includes("Array.prototype.at") &&
    contentUtf8.includes("Object.hasOwn") &&
    contentUtf8.includes("String.prototype.trimStart")
  );
}

function walk(dir: string): string[] {
  if (!fs.existsSync(dir)) {
    return [];
  }
  const results: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walk(full));
    } else {
      results.push(full);
    }
  }
  return results;
}

function runBundleScan(): void {
  const staticDir = path.resolve(process.cwd(), ".next", "static");
  const serverAppDir = path.resolve(process.cwd(), ".next", "server", "app");

  if (!fs.existsSync(staticDir)) {
    console.error("ERROR: .next/static not found. Run `pnpm build` first.");
    process.exit(1);
  }

  const staticFiles = walk(staticDir);
  const prerenderedFiles = walk(serverAppDir).filter(
    (f) => f.endsWith(".html") || f.endsWith(".rsc"),
  );

  const findings: Array<{ file: string; label: string }> = [];
  let modernJsRawBytes = 0;
  let modernJsGzipBytes = 0;
  let legacyPolyfillRawBytes = 0;
  let legacyPolyfillGzipBytes = 0;
  let jsFileCount = 0;

  for (const file of staticFiles) {
    const rel = path.relative(process.cwd(), file);
    if (isForbiddenStaticAsset(rel)) {
      findings.push({ file: rel, label: "Leaked browser source map (.map)" });
      continue;
    }

    const content = fs.readFileSync(file);
    const isScannableText =
      file.endsWith(".js") ||
      file.endsWith(".mjs") ||
      file.endsWith(".css") ||
      file.endsWith(".json");

    if (!isScannableText) {
      continue;
    }

    const text = content.toString("utf8");

    if (file.endsWith(".js") || file.endsWith(".mjs")) {
      jsFileCount++;
      const gzipped = zlib.gzipSync(content, { level: 9 }).byteLength;
      if (isLegacyPolyfillChunk(text)) {
        legacyPolyfillRawBytes += content.byteLength;
        legacyPolyfillGzipBytes += gzipped;
      } else {
        modernJsRawBytes += content.byteLength;
        modernJsGzipBytes += gzipped;
      }
    }

    for (const label of scanTextForForbiddenLeaks(text)) {
      findings.push({ file: rel, label });
    }
  }

  for (const file of prerenderedFiles) {
    const rel = path.relative(process.cwd(), file);
    const text = fs.readFileSync(file, "utf8");
    for (const label of scanTextForForbiddenLeaks(text)) {
      findings.push({ file: rel, label: `Prerendered output leak: ${label}` });
    }
  }

  const modernRawKb = (modernJsRawBytes / 1024).toFixed(2);
  const modernGzipKb = modernJsGzipBytes / 1024;
  const legacyRawKb = (legacyPolyfillRawBytes / 1024).toFixed(2);
  const legacyGzipKb = (legacyPolyfillGzipBytes / 1024).toFixed(2);

  console.log(
    `[scan:bundle] Scanned ${staticFiles.length} static assets (${jsFileCount} JS chunks) + ${prerenderedFiles.length} prerendered HTML/RSC files`,
  );
  console.log(
    `[scan:bundle] Modern JS chunks: ${modernRawKb} KB raw / ${modernGzipKb.toFixed(2)} KB gzipped (budget <= ${MODERN_JS_GZIP_BUDGET_KB} KB)`,
  );
  console.log(
    `[scan:bundle] Legacy noModule polyfill (excluded from modern browsers): ${legacyRawKb} KB raw / ${legacyGzipKb} KB gzipped`,
  );

  if (findings.length > 0) {
    console.error("[scan:bundle] FAILED — Forbidden leaks or source maps found:");
    for (const f of findings) {
      console.error(`  - ${f.label} in ${f.file}`);
    }
    process.exit(1);
  }

  if (modernGzipKb > MODERN_JS_GZIP_BUDGET_KB) {
    console.error(
      `[scan:bundle] FAILED — Modern JS gzip size (${modernGzipKb.toFixed(2)} KB) exceeds CI budget (${MODERN_JS_GZIP_BUDGET_KB} KB).`,
    );
    process.exit(1);
  }

  console.log(
    "[scan:bundle] PASSED — 0 Firebase keys, 0 secrets, 0 source maps, and within CI JS budget.",
  );
}

const isDirectExecution =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectExecution) {
  runBundleScan();
}
