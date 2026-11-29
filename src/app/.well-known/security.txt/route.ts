import { NextResponse } from "next/server";

export function GET(): NextResponse {
  const baseUrl = (process.env.APP_BASE_URL ?? "http://localhost:3000").replace(/\/$/, "");
  const body = [
    "# RFC 9116 Security Policy — SentinelDesk",
    "Contact: https://github.com/MASTER-TANKHUN",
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
      "Cache-Control": "public, max-age=3600",
      "X-Content-Type-Options": "nosniff",
    },
  });
}
