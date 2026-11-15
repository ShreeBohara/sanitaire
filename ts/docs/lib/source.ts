import { defineDocs } from 'fumadocs-mdx/macro';
import { loader, type InferPageType, type MetaData, type StaticSource } from 'fumadocs-core/source';
import { pageSchema } from 'fumadocs-core/source/schema';
import type * as PageTree from 'fumadocs-core/page-tree';
import { folderIndexPlugin, readmeAsIndex } from '@/lib/tree';

export const baseUrl = '/docs';

// Every page must have a `title` and a `description` in its frontmatter; the build fails otherwise.
const frontmatter = pageSchema.required({ description: true });

// The content is read in place from the repository root (paths are relative to this app).
//   docs/**  -> /docs/**
//   specs/** -> /docs/specs/**
const docs = defineDocs({
  dir: '../../docs',
  docs: { schema: frontmatter },
  meta: { files: ['**/meta.json', '**/meta.yaml'] },
});

const specs = defineDocs({
  dir: '../../specs',
  docs: { schema: frontmatter },
  meta: { files: ['**/meta.json', '**/meta.yaml'] },
});

// Default sidebar order and folder titles, so the content directories need no `meta.json`.
// A `meta.json` at the same place in `docs/` or `specs/` replaces the default.
const navigation: StaticSource<{ pageData: never; metaData: MetaData }> = {
  files: [
    {
      type: 'meta',
      path: 'meta.json',
      data: {
        pages: ['index', 'specs', 'threat-model', 'control-crosswalk', 'adr', 'roadmap', '...'],
      },
    },
    { type: 'meta', path: 'specs/meta.json', data: { title: 'Specifications' } },
    { type: 'meta', path: 'adr/meta.json', data: { title: 'Architecture decisions' } },
  ],
};

export const source = loader(
  {
    // Later sources win when two files have the same path, so `navigation` goes first.
    navigation,
    docs: readmeAsIndex(docs.toFumadocsSource()),
    specs: readmeAsIndex(specs.toFumadocsSource({ baseDir: 'specs' })),
  },
  {
    baseUrl,
    plugins: [folderIndexPlugin()],
  },
);

export type Page = InferPageType<typeof source>;

/**
 * Folders that have no index page of their own (like `docs/adr/`) and get a generated
 * overview page instead, listing their children. See `folderIndexPlugin()`.
 */
export function getGeneratedIndexes(): PageTree.Folder[] {
  const folders: PageTree.Folder[] = [];
  const visit = (nodes: PageTree.Node[]) => {
    for (const node of nodes) {
      if (node.type !== 'folder') continue;
      if (node.index && !source.getPageByUrl(node.index.url)) folders.push(node);
      visit(node.children);
    }
  };
  visit(source.getPageTree().children);
  return folders;
}

/** The slugs of a URL under `baseUrl`, e.g. `/docs/adr` -> `['adr']`. */
export function urlToSlugs(url: string): string[] {
  return url
    .slice(baseUrl.length)
    .split('/')
    .filter((segment) => segment.length > 0)
    .map((segment) => decodeURIComponent(segment));
}
