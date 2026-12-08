import "server-only";
import crypto from "node:crypto";
import net from "node:net";
import { isValidHexSecret32B } from "./hkdf";

export type TrustProxyMode = "none" | "vercel" | "whitelist";

export interface ExtractClientIpOptions {
  mode: TrustProxyMode;
  trustedProxies?: readonly string[];
  socketIp?: string;
}

type HeaderSource = Headers | Readonly<Record<string, string | undefined>>;

const IPV6_ZONE_RE = /^[A-Za-z0-9._-]{1,32}$/;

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

function parseStrictIp(raw: string | undefined): string | null {
  if (!raw) {
    return null;
  }
  let cleaned = raw.trim();
  if (cleaned.length === 0 || cleaned.length > 64) {
    return null;
  }

  // Only allow RFC 3986 brackets and RFC 6874 zone IDs on IPv6 (must contain ':')
  if (cleaned.startsWith("[") || cleaned.endsWith("]")) {
    if (!cleaned.startsWith("[") || !cleaned.endsWith("]")) {
      return null;
    }
    cleaned = cleaned.slice(1, -1);
    if (!cleaned.includes(":")) {
      return null;
    }
  }

  const zoneIndex = cleaned.indexOf("%");
  if (zoneIndex !== -1) {
    const addrPart = cleaned.slice(0, zoneIndex);
    const zonePart = cleaned.slice(zoneIndex + 1);
    if (!addrPart.includes(":") || !IPV6_ZONE_RE.test(zonePart)) {
      return null;
    }
    cleaned = addrPart;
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

function unwrapMappedIpv4(hextets: readonly number[]): string | null {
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
  return null;
}

function canonicalizeExactIp(raw: string | undefined): string | null {
  const valid = parseStrictIp(raw);
  if (!valid) {
    return null;
  }
  if (net.isIPv4(valid)) {
    return valid;
  }
  const hextets = expandIpv6ToHextets(valid);
  if (!hextets) {
    return null;
  }
  const mappedIpv4 = unwrapMappedIpv4(hextets);
  if (mappedIpv4) {
    return mappedIpv4;
  }
  return hextets.map((h) => h.toString(16).padStart(4, "0")).join(":");
}

const CANONICAL_IPV6_SLASH64_RE = /^[0-9a-f]{4}:[0-9a-f]{4}:[0-9a-f]{4}:[0-9a-f]{4}::\/64$/i;

export function normalizeIpForRateLimit(rawIp: string): string {
  const trimmed = rawIp.trim();
  // OPUS-10: Idempotent on already-normalized IPv6 /64 prefix strings
  if (CANONICAL_IPV6_SLASH64_RE.test(trimmed)) {
    return trimmed.toLowerCase();
  }

  const valid = parseStrictIp(trimmed);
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

  const mappedIpv4 = unwrapMappedIpv4(hextets);
  if (mappedIpv4) {
    return mappedIpv4;
  }

  const prefix = hextets
    .slice(0, 4)
    .map((h) => h.toString(16).padStart(4, "0"))
    .join(":");
  return `${prefix}::/64`;
}

export function extractClientIp(headers: HeaderSource, options: ExtractClientIpOptions): string {
  const safeSocketIp = canonicalizeExactIp(options.socketIp);

  if (options.mode === "none") {
    return safeSocketIp ?? "unknown";
  }

  if (options.mode === "vercel") {
    const vercelHeader = getHeader(headers, "x-vercel-forwarded-for");
    if (vercelHeader) {
      const firstEntry = vercelHeader.split(",").at(0);
      const parsed = canonicalizeExactIp(firstEntry);
      if (parsed) {
        return parsed;
      }
    }
    const realIp = canonicalizeExactIp(getHeader(headers, "x-real-ip"));
    if (realIp) {
      return realIp;
    }
    return safeSocketIp ?? "unknown";
  }

  // mode === "whitelist": right-to-left XFF parsing using canonicalized IPs
  const trustedSet = new Set(
    (options.trustedProxies ?? [])
      .map((entry) => canonicalizeExactIp(entry))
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
    const hop = canonicalizeExactIp(hops.at(i));
    if (!hop) {
      return safeSocketIp;
    }
    if (!trustedSet.has(hop)) {
      return hop;
    }
  }

  return safeSocketIp;
}

export function hashIp(ip: string, secretHex: string): string {
  if (!isValidHexSecret32B(secretHex)) {
    throw new Error("IP_HMAC_SECRET must be an even-length hex string (>= 64 hex chars).");
  }
  const normalized = normalizeIpForRateLimit(ip);
  return crypto
    .createHmac("sha256", Buffer.from(secretHex, "hex"))
    .update(normalized, "utf8")
    .digest("hex");
}
