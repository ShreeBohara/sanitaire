import { defineConfig } from 'fumadocs-mdx/config';

// Global MDX options. The collections themselves are defined in `lib/source.ts`.
export default defineConfig({
  mdxOptions: {
    rehypeCodeOptions: {
      themes: { light: 'github-light', dark: 'github-dark' },
      // Shiki has no grammar for some fence languages we use (e.g. `tla`): render those as
      // plain text instead of failing the build.
      fallbackLanguage: 'plaintext',
    },
  },
});
