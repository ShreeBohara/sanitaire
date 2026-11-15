import {
  getSlugs,
  type LoaderPlugin,
  type MetaData,
  type PageData,
  type StaticSource,
} from 'fumadocs-core/source';
import type * as PageTree from 'fumadocs-core/page-tree';

const README = /(^|\/)readme\.(mdx?)$/i;

/**
 * Treat `README.md` as the index page of its folder, the way GitHub renders it, e.g.
 * `specs/tla/README.md` is served at `/docs/specs/tla`. A folder that also has an
 * `index.md` keeps that as its index.
 */
export function readmeAsIndex<C extends { pageData: PageData; metaData: MetaData }>(
  source: StaticSource<C>,
): StaticSource<C> {
  const paths = new Set(source.files.map((file) => file.path));
  const files = source.files.map((file) => {
    const match = file.type === 'page' ? README.exec(file.path) : null;
    if (!match) return file;
    const dir = file.path.slice(0, match.index + (match[1] ?? '').length);
    if (paths.has(`${dir}index.md`) || paths.has(`${dir}index.mdx`)) return file;
    return { ...file, path: `${dir}index.${match[2]}` };
  });
  return { ...source, files };
}

/**
 * - A folder without an index page (e.g. `docs/adr/`) gets one at the folder's URL; the
 *   docs route renders it as a list of the folder's pages (see `getGeneratedIndexes()`).
 * - A folder whose only page is its index (e.g. `specs/tla/`) is shown as a plain link.
 */
export function folderIndexPlugin(): LoaderPlugin {
  return {
    name: 'sanitaire:folder-index',
    transformPageTree: {
      folder(node, folderPath) {
        if (folderPath === '' || node.index || node.root) return node;
        const url = this.options.url(getSlugs(`${folderPath}/index.md`), this.locale);
        // A page may already live at that URL (e.g. `adr.md` next to `adr/`).
        for (const file of this.storage.files.values()) {
          if (file.format === 'page' && this.options.url(file.slugs, this.locale) === url) return node;
        }
        return {
          ...node,
          index: {
            $id: `${node.$id ?? folderPath}:index`,
            type: 'page',
            name: node.name,
            description: node.description,
            url,
          },
        };
      },
      root(node) {
        return { ...node, children: node.children.map(collapseIndexOnlyFolders) };
      },
    },
  };
}

function collapseIndexOnlyFolders(node: PageTree.Node): PageTree.Node {
  if (node.type !== 'folder') return node;
  if (node.index && node.children.length === 0) return node.index;
  return { ...node, children: node.children.map(collapseIndexOnlyFolders) };
}
