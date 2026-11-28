import createNextIntlPlugin from "next-intl/plugin";

import { fileURLToPath } from "node:url";

const isExport = process.env.NEXT_EXPORT === "1";
const isMock = process.env.NEXT_PUBLIC_MOCK === "1";

function envConfig() {
  if (isExport) {
    return { output: "export", images: { unoptimized: true }, trailingSlash: true };
  }
  if (isMock) {
    return { images: { unoptimized: true } };
  }
  return {
    async rewrites() {
      const backend = process.env.AUTOPENTEST_API ?? "http://localhost:8787";
      return [{ source: "/api/:path*", destination: `${backend}/api/:path*` }];
    },
  };
}

/** @type {import('next').NextConfig} */
const nextConfig = {
  turbopack: { root: fileURLToPath(new URL(".", import.meta.url)) },
  reactCompiler: true,
  allowedDevOrigins: ["*.*.*.*"],
  compiler: {
    removeConsole: process.env.NODE_ENV === "production",
  },
  ...envConfig(),
};

const withNextIntl = createNextIntlPlugin("./src/i18n/request.ts");

export default withNextIntl(nextConfig);
