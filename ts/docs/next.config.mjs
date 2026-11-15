import path from 'node:path';
import { createMDX } from 'fumadocs-mdx/next';

// The content is not copied into this app: it is read in place from `docs/` and `specs/`
// at the repository root, so Turbopack's root must include them.
const repoRoot = path.join(import.meta.dirname, '..', '..');

/** @type {import('next').NextConfig} */
const config = {
  // Plain static files in `out/`, served as Cloudflare Workers static assets (see wrangler.jsonc).
  output: 'export',
  reactStrictMode: true,
  // There is no image optimisation server in a static export.
  images: { unoptimized: true },
  turbopack: { root: repoRoot },
  outputFileTracingRoot: repoRoot,
  // Don't let `next dev` write an AGENTS.md into this package when it detects a coding agent.
  agentRules: false,
};

export default createMDX()(config);
