import { createFromSource } from 'fumadocs-core/search/server';
import { source } from '@/lib/source';

// Written to `out/api/search.json` at build time and searched in the browser
// (see components/search.tsx): a static export has no search server.
export const dynamic = 'force-static';
export const { staticGET: GET } = createFromSource(source);
