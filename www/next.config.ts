import type { NextConfig } from "next";

/**
 * Build modes.
 *
 * Default: a Node server build (`next build` + `next start`, or the standalone
 * output in the Dockerfile). The blog (/blogs) and contact form (/contact)
 * need it: they read and write OpsAPI on the server, with ISR revalidation and
 * the /api/revalidate and /api/contact route handlers.
 *
 * NEXT_STATIC_EXPORT=true: the old GitHub Pages static export. It cannot build
 * the server routes above, so it fails while they exist; see README.md.
 */
const isStaticExport = process.env.NEXT_STATIC_EXPORT === "true";

/** e.g. "/wslvault" for a GitHub project page. Empty for the custom domain. */
const basePath = process.env.NEXT_PUBLIC_BASE_PATH ?? "";

const nextConfig: NextConfig = {
  ...(isStaticExport
    ? {
        output: "export",
        // Pages has no image optimiser.
        images: { unoptimized: true },
        // Emits /path/index.html, so deep links resolve without rewrite rules.
        trailingSlash: true,
      }
    : {
        // A self-contained server in .next/standalone for the Docker image.
        output: "standalone",
        // The pod's root filesystem is read-only (deploy/helm/wslvault-www): keep
        // regenerated blog pages in memory, not under .next/server.
        experimental: { isrFlushToDisk: false },
      }),

  ...(basePath ? { basePath, assetPrefix: basePath } : {}),
};

export default nextConfig;
