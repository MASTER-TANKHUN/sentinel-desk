import type { Metadata } from "next";
import type { ReactNode } from "react";
import { getCanonicalSiteOrigin } from "@/lib/seo";
import "./globals.css";

export function generateMetadata(): Metadata {
  return {
    metadataBase: new URL(getCanonicalSiteOrigin()),
  };
}

export default function RootLayout({ children }: { children: ReactNode }) {
  return children;
}
