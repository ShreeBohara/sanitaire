import { Card, Cards } from 'fumadocs-ui/components/card';
import { DocsBody, DocsDescription, DocsPage, DocsTitle } from 'fumadocs-ui/layouts/docs/page';
import defaultMdxComponents from 'fumadocs-ui/mdx';
import type { AnchorHTMLAttributes } from 'react';
import type * as PageTree from 'fumadocs-core/page-tree';
import type { Metadata } from 'next';
import { notFound } from 'next/navigation';
import { getMDXComponents } from '@/components/mdx';
import { siteName } from '@/lib/layout.shared';
import { createLinkResolver } from '@/lib/links';
import { getGeneratedIndexes, source, urlToSlugs, type Page as ContentPage } from '@/lib/source';

export default async function Page(props: PageProps<'/docs/[[...slug]]'>) {
  const { slug } = await props.params;
  const page = source.getPage(slug);
  if (page) return <ContentPageView page={page} />;

  const folder = findGeneratedIndex(slug);
  if (folder) return <FolderIndexView folder={folder} />;

  notFound();
}

function ContentPageView({ page }: { page: ContentPage }) {
  const MDX = page.data.body;
  const resolve = createLinkResolver(page);
  const Link = defaultMdxComponents.a;

  return (
    <DocsPage toc={page.data.toc} full={page.data.full}>
      <DocsTitle>{page.data.title}</DocsTitle>
      <DocsDescription>{page.data.description}</DocsDescription>
      <DocsBody>
        <MDX
          components={getMDXComponents({
            a: ({ href, ...rest }: AnchorHTMLAttributes<HTMLAnchorElement>) => (
              <Link href={href === undefined ? href : resolve(href)} {...rest} />
            ),
          })}
        />
      </DocsBody>
    </DocsPage>
  );
}

/** The generated overview of a folder without an index page, e.g. `/docs/adr`. */
function FolderIndexView({ folder }: { folder: PageTree.Folder }) {
  return (
    <DocsPage>
      <DocsTitle>{folder.name}</DocsTitle>
      {folder.description ? <DocsDescription>{folder.description}</DocsDescription> : null}
      <DocsBody>
        <Cards>
          {folder.children.map((node) => {
            if (node.type === 'separator') return null;
            const item = node.type === 'folder' ? node.index : node;
            if (!item) return null;
            return (
              <Card
                key={item.$id ?? item.url}
                href={item.url}
                title={node.name}
                description={node.description ?? item.description ?? childTitles(node)}
              />
            );
          })}
        </Cards>
      </DocsBody>
    </DocsPage>
  );
}

/** For a sub-folder card without a description: the titles of its pages. */
function childTitles(node: PageTree.Node): string | undefined {
  if (node.type !== 'folder') return undefined;
  const titles = node.children.flatMap((child) =>
    child.type !== 'separator' && typeof child.name === 'string' ? [child.name] : [],
  );
  return titles.length > 0 ? titles.join(', ') : undefined;
}

function findGeneratedIndex(slug: string[] = []): PageTree.Folder | undefined {
  const key = slug.join('/');
  return getGeneratedIndexes().find((folder) => urlToSlugs(folder.index!.url).join('/') === key);
}

export const dynamicParams = false;

export function generateStaticParams() {
  return [
    ...source.generateParams(),
    ...getGeneratedIndexes().map((folder) => ({ slug: urlToSlugs(folder.index!.url) })),
  ];
}

export async function generateMetadata(props: PageProps<'/docs/[[...slug]]'>): Promise<Metadata> {
  const { slug } = await props.params;
  const page = source.getPage(slug);
  if (page) {
    return {
      // `docs/index.md` is titled "Sanitaire": avoid "Sanitaire | Sanitaire".
      title: page.data.title === siteName ? { absolute: siteName } : page.data.title,
      description: page.data.description,
    };
  }

  const folder = findGeneratedIndex(slug);
  if (folder && typeof folder.name === 'string') return { title: folder.name };

  notFound();
}
