import path from 'node:path';
import { source, type Page } from '@/lib/source';

/**
 * Resolve GitHub-style relative links to other Markdown files, like
 * `../specs/tla/README.md#properties`, against the location of the current page's source
 * file, so the same link works on GitHub and on the site. Site URLs (`/docs/roadmap`),
 * anchors, external links and links that match no page are returned unchanged.
 */
export function createLinkResolver(page: Page): (href: string) => string {
  // Source file locations are relative to this app, e.g. `../../docs/roadmap.md`.
  const pagesByFile = new Map<string, Page>();
  for (const other of source.getPages()) {
    if (other.absolutePath) pagesByFile.set(path.posix.normalize(other.absolutePath), other);
  }
  const from = page.absolutePath && path.posix.dirname(path.posix.normalize(page.absolutePath));

  return (href) => {
    if (!from || href.startsWith('#') || href.startsWith('/') || /^[a-z][a-z\d+.-]*:/i.test(href)) {
      return href;
    }
    const hashAt = href.indexOf('#');
    const target = hashAt === -1 ? href : href.slice(0, hashAt);
    const hash = hashAt === -1 ? '' : href.slice(hashAt);
    if (target === '') return href;

    let decoded = target;
    try {
      decoded = decodeURI(target);
    } catch {
      // keep the raw value
    }
    const file = path.posix.join(from, decoded);
    const candidates = /\.mdx?$/i.test(file)
      ? [file]
      : ['README.md', 'index.md', 'index.mdx'].map((name) => path.posix.join(file, name));

    for (const candidate of candidates) {
      const linked = pagesByFile.get(candidate);
      if (linked) return linked.url + hash;
    }
    return href;
  };
}
