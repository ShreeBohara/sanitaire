import './global.css';
import type { Metadata } from 'next';
import { Provider } from '@/components/provider';
import { siteName, tagline } from '@/lib/layout.shared';

export const metadata: Metadata = {
  title: {
    default: `${siteName}: ${tagline}`,
    template: `%s | ${siteName}`,
  },
  description: tagline,
};

// No web fonts: the system font stack keeps the site free of network requests to font hosts.
export default function Layout({ children }: LayoutProps<'/'>) {
  return (
    <html lang="en" suppressHydrationWarning>
      <body className="flex min-h-screen flex-col">
        <Provider>{children}</Provider>
      </body>
    </html>
  );
}
