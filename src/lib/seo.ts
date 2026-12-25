import type { Metadata } from "next";

export const CREATOR_HANDLE = "Master T";
export const CREATOR_GITHUB_URL = "https://github.com/MASTER-TANKHUN";
export const SECUREAUTH_REPO_URL = "https://github.com/MASTER-TANKHUN/SecureAuth";

export function getCanonicalSiteOrigin(
  env: Readonly<Record<string, string | undefined>> = process.env,
): string {
  const raw = env.APP_BASE_URL?.trim();
  if (raw) {
    try {
      return new URL(raw).origin;
    } catch {
      // Fall back safely when APP_BASE_URL is unset or invalid in local tests
    }
  }
  return "http://localhost:3000";
}

/**
 * ASVS 5.0 V1.2: Safe JSON-LD serialization escaping `<`, `>`, `&`, and Unicode line separators
 * so script breakout (`</script>`) is structurally impossible.
 */
export function serializeJsonLd(data: unknown): string {
  return (JSON.stringify(data) ?? "null")
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

export function buildPublicMetadata(input: {
  locale: "en" | "th";
  routePath: "" | "/credits";
  title: string;
  description: string;
  useAbsoluteTitle?: boolean;
  origin?: string;
}): Metadata {
  const origin = input.origin ?? getCanonicalSiteOrigin();
  const suffix = input.routePath;
  const enUrl = `${origin}/en${suffix}`;
  const thUrl = `${origin}/th${suffix}`;
  const canonicalUrl = input.locale === "th" ? thUrl : enUrl;

  return {
    metadataBase: new URL(origin),
    title: input.useAbsoluteTitle ? { absolute: input.title } : input.title,
    description: input.description,
    alternates: {
      canonical: canonicalUrl,
      languages: {
        en: enUrl,
        th: thUrl,
        "x-default": enUrl,
      },
    },
    openGraph: {
      type: "website",
      siteName: "SentinelDesk",
      locale: input.locale === "th" ? "th_TH" : "en_US",
      alternateLocale: input.locale === "th" ? ["en_US"] : ["th_TH"],
      url: canonicalUrl,
      title: input.title,
      description: input.description,
      images: [
        {
          url: `${origin}/opengraph-image`,
          width: 1200,
          height: 630,
          type: "image/png",
          alt: "SentinelDesk — Zero-Client-DB Vulnerability & Remediation Triage",
        },
      ],
    },
    twitter: {
      card: "summary_large_image",
      title: input.title,
      description: input.description,
      images: [`${origin}/opengraph-image`],
    },
    robots: {
      index: true,
      follow: true,
    },
  };
}

export function buildLandingJsonLd(locale: "en" | "th", origin = getCanonicalSiteOrigin()) {
  return {
    "@context": "https://schema.org",
    "@type": "SoftwareApplication",
    name: "SentinelDesk",
    applicationCategory: "SecurityApplication",
    operatingSystem: "Web",
    inLanguage: locale,
    url: `${origin}/${locale}`,
    description:
      locale === "th"
        ? "ระบบจัดการช่องโหว่ หลักฐาน และงานแก้ไขด้านความปลอดภัยบน Next.js 16 และ Firestore แบบ Zero-Client-DB Strict BFF"
        : "Vulnerability, findings, and remediation triage platform on Next.js 16 and locked server-only Firestore under OWASP ASVS 5.0 L2 and L3 application controls.",
    author: {
      "@type": "Person",
      name: CREATOR_HANDLE,
      url: CREATOR_GITHUB_URL,
    },
  };
}

export function buildCreditsJsonLd(locale: "en" | "th", origin = getCanonicalSiteOrigin()) {
  return {
    "@context": "https://schema.org",
    "@type": "AboutPage",
    name:
      locale === "th"
        ? "เกี่ยวกับผู้สร้างและสถาปัตยกรรม SentinelDesk"
        : "About SentinelDesk & Creator Credits",
    inLanguage: locale,
    url: `${origin}/${locale}/credits`,
    mainEntity: {
      "@type": "Person",
      name: CREATOR_HANDLE,
      url: CREATOR_GITHUB_URL,
      sameAs: [CREATOR_GITHUB_URL, SECUREAUTH_REPO_URL],
    },
  };
}
