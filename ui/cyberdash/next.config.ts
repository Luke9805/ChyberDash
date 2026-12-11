import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // Build autonoma in .next/standalone (server.js + solo i file necessari): l'immagine Docker
  // della dashboard non deve installare node_modules (vedi Dockerfile).
  output: "standalone",
  experimental: {
    agentFeedback: true,
  },
  cacheComponents: true,
  partialPrefetching: true,
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
};

export default nextConfig;
