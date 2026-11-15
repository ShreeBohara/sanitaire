import Link from 'next/link';
import { siteName, tagline } from '@/lib/layout.shared';

export default function HomePage() {
  return (
    <div className="flex flex-1 flex-col items-center justify-center gap-6 px-6 py-24 text-center">
      <h1 className="text-4xl font-bold tracking-tight sm:text-5xl">{siteName}</h1>
      <p className="max-w-xl text-lg text-fd-muted-foreground">{tagline}</p>
      <Link
        href="/docs"
        className="rounded-full bg-fd-primary px-5 py-2.5 text-sm font-medium text-fd-primary-foreground transition-opacity hover:opacity-90"
      >
        Read the docs
      </Link>
    </div>
  );
}
