import { NextResponse } from "next/server";
import { CREATOR_GITHUB_URL, getCanonicalSiteOrigin } from "@/lib/seo";

export const dynamic = "force-dynamic";

export function GET(): NextResponse {
  const baseUrl = getCanonicalSiteOrigin();
  const body = [
    "# RFC 9116 Security Policy — SentinelDesk",
    `Contact: ${CREATOR_GITHUB_URL}`,
    "Expires: 2027-11-29T00:00:00.000Z",
    "Preferred-Languages: en, th",
    `Canonical: ${baseUrl}/.well-known/security.txt`,
    `Policy: ${baseUrl}/en/credits`,
    "",
  ].join("\n");

  return new NextResponse(body, {
    status: 200,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "X-Content-Type-Options": "nosniff",
    },
  });
}
