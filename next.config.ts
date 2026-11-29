import type { NextConfig } from "next";
import createNextIntlPlugin from "next-intl/plugin";

const withNextIntl = createNextIntlPlugin("./src/i18n/request.ts");

const nextConfig: NextConfig = {
  poweredByHeader: false,
  productionBrowserSourceMaps: false,
  reactStrictMode: true,
  serverExternalPackages: ["@node-rs/argon2", "firebase-admin", "@google-cloud/kms", "pino"],
  images: {
    // Anti-SSRF: disallow arbitrary remote image proxying via /_next/image
    remotePatterns: [],
  },
  experimental: {
    useTypeScriptCli: true,
    optimizePackageImports: ["lucide-react"],
  },
};

export default withNextIntl(nextConfig);
