import type { MetadataRoute } from "next";
import { getCanonicalSiteOrigin } from "@/lib/seo";

export const dynamic = "force-dynamic";

export default function sitemap(): MetadataRoute.Sitemap {
  const origin = getCanonicalSiteOrigin();
  const lastModified = new Date("2026-12-25T00:00:00.000Z");

  return [
    {
      url: `${origin}/en`,
      lastModified,
      changeFrequency: "weekly",
      priority: 1,
      alternates: {
        languages: {
          en: `${origin}/en`,
          th: `${origin}/th`,
          "x-default": `${origin}/en`,
        },
      },
    },
    {
      url: `${origin}/th`,
      lastModified,
      changeFrequency: "weekly",
      priority: 1,
      alternates: {
        languages: {
          en: `${origin}/en`,
          th: `${origin}/th`,
          "x-default": `${origin}/en`,
        },
      },
    },
    {
      url: `${origin}/en/credits`,
      lastModified,
      changeFrequency: "monthly",
      priority: 0.7,
      alternates: {
        languages: {
          en: `${origin}/en/credits`,
          th: `${origin}/th/credits`,
          "x-default": `${origin}/en/credits`,
        },
      },
    },
    {
      url: `${origin}/th/credits`,
      lastModified,
      changeFrequency: "monthly",
      priority: 0.7,
      alternates: {
        languages: {
          en: `${origin}/en/credits`,
          th: `${origin}/th/credits`,
          "x-default": `${origin}/en/credits`,
        },
      },
    },
  ];
}
