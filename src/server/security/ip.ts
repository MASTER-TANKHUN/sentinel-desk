import "server-only";
import crypto from "node:crypto";
import net from "node:net";

export type TrustProxyMode = "none" | "vercel" | "whitelist";

export interface ExtractClientIpOptions {
  mode: TrustProxyMode;
  trustedProxies?: readonly string[];
  socketIp?: string;
}

type HeaderSource = Headers | Readonly<Record<string, string | undefined>>;

function getHeader(headers: HeaderSource, name: string): string | undefined {
  if (headers instanceof Headers) {
    return headers.get(name) ?? undefined;
  }
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) {
      return v;
    }
  }
  return undefined;
}

function stripBracketsAndZone(raw: string): string {
  let s = raw.trim();
  if (s.startsWith("[") && s.endsWith("]")) {
    s = s.slice(1, -1);
  }
  const zoneIndex = s.indexOf("%");
  if (zoneIndex !== -1) {
    s = s.slice(0, zoneIndex);
  }
  return s;
}

function parseStrictIp(raw: string | undefined): string | null {
  if (!raw) {
    return null;
  }
  const cleaned = stripBracketsAndZone(raw);
  if (cleaned.length === 0 || cleaned.length > 64) {
    return null;
  }
  const kind = net.isIP(cleaned);
  return kind === 4 || kind === 6 ? cleaned : null;
}

function expandIpv6ToHextets(ip: string): number[] | null {
  const lower = ip.toLowerCase();
  const doubleColonParts = lower.split("::");
  if (doubleColonParts.length > 2) {
    return null;
  }

  const parseSegment = (segment: string): number[] | null => {
    if (segment === "") {
      return [];
    }
    const tokens = segment.split(":");
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens.at(i);
      if (token === undefined || token === "") {
        return null;
      }
      if (token.includes(".")) {
        if (i !== tokens.length - 1 || !net.isIPv4(token)) {
          return null;
        }
        const octets = token.split(".").map((n) => Number.parseInt(n, 10));
        const o0 = octets.at(0) ?? 0;
        const o1 = octets.at(1) ?? 0;
        const o2 = octets.at(2) ?? 0;
        const o3 = octets.at(3) ?? 0;
        out.push((o0 << 8) | o1, (o2 << 8) | o3);
      } else {
        const val = Number.parseInt(token, 16);
        if (Number.isNaN(val) || val < 0 || val > 0xffff) {
          return null;
        }
        out.push(val);
      }
    }
    return out;
  };

  const left = parseSegment(doubleColonParts.at(0) ?? "");
  if (left === null) {
    return null;
  }

  if (doubleColonParts.length === 1) {
    return left.length === 8 ? left : null;
  }

  const right = parseSegment(doubleColonParts.at(1) ?? "");
  if (right === null) {
    return null;
  }

  const missing = 8 - (left.length + right.length);
  if (missing < 1) {
    return null;
  }

  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

export function normalizeIpForRateLimit(rawIp: string): string {
  const valid = parseStrictIp(rawIp);
  if (!valid) {
    return "unknown";
  }

  if (net.isIPv4(valid)) {
    return valid;
  }

  const hextets = expandIpv6ToHextets(valid);
  if (!hextets) {
    return "unknown";
  }

  // Unwrap IPv4-mapped IPv6 (::ffff:0:0/96) to canonical IPv4
  if (
    hextets.at(0) === 0 &&
    hextets.at(1) === 0 &&
    hextets.at(2) === 0 &&
    hextets.at(3) === 0 &&
    hextets.at(4) === 0 &&
    hextets.at(5) === 0xffff
  ) {
    const hi = hextets.at(6) ?? 0;
    const lo = hextets.at(7) ?? 0;
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }

  const prefix = hextets
    .slice(0, 4)
    .map((h) => h.toString(16).padStart(4, "0"))
    .join(":");
  return `${prefix}::/64`;
}

export function extractClientIp(headers: HeaderSource, options: ExtractClientIpOptions): string {
  const safeSocketIp = parseStrictIp(options.socketIp);

  if (options.mode === "none") {
    return safeSocketIp ?? "unknown";
  }

  if (options.mode === "vercel") {
    const vercelHeader = getHeader(headers, "x-vercel-forwarded-for");
    if (vercelHeader) {
      const firstEntry = vercelHeader.split(",").at(0);
      const parsed = parseStrictIp(firstEntry);
      if (parsed) {
        return parsed;
      }
    }
    const realIp = parseStrictIp(getHeader(headers, "x-real-ip"));
    if (realIp) {
      return realIp;
    }
    return safeSocketIp ?? "unknown";
  }

  // mode === "whitelist": right-to-left XFF parsing only when socketIp is a trusted proxy
  const trustedSet = new Set(
    (options.trustedProxies ?? [])
      .map((entry) => parseStrictIp(entry))
      .filter((entry): entry is string => entry !== null),
  );

  if (!safeSocketIp || !trustedSet.has(safeSocketIp)) {
    return safeSocketIp ?? "unknown";
  }

  const xff = getHeader(headers, "x-forwarded-for");
  if (!xff) {
    return safeSocketIp;
  }

  const hops = xff.split(",").map((part) => part.trim());
  for (let i = hops.length - 1; i >= 0; i--) {
    const hop = parseStrictIp(hops.at(i));
    if (!hop) {
      return safeSocketIp;
    }
    if (!trustedSet.has(hop)) {
      return hop;
    }
  }

  return safeSocketIp;
}

const HEX_SECRET_RE = /^[0-9a-fA-F]{64,}$/;

export function hashIp(ip: string, secretHex: string): string {
  if (!HEX_SECRET_RE.test(secretHex)) {
    throw new Error("IP_HMAC_SECRET must be at least 64 hex characters (32 bytes).");
  }
  const normalized = normalizeIpForRateLimit(ip);
  return crypto
    .createHmac("sha256", Buffer.from(secretHex, "hex"))
    .update(normalized, "utf8")
    .digest("hex");
}
