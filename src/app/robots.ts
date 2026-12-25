import type { MetadataRoute } from "next";
import { getCanonicalSiteOrigin } from "@/lib/seo";

export const dynamic = "force-dynamic";

export default function robots(): MetadataRoute.Robots {
  const origin = getCanonicalSiteOrigin();
  return {
    rules: [
      {
        userAgent: "*",
        allow: ["/", "/en", "/th", "/en/credits", "/th/credits", "/.well-known/security.txt"],
        disallow: [
          "/api",
          "/app",
          "/admin",
          "/auth",
          "/en/app",
          "/th/app",
          "/en/admin",
          "/th/admin",
          "/en/auth",
          "/th/auth",
        ],
      },
    ],
    sitemap: `${origin}/sitemap.xml`,
    host: origin,
  };
}
