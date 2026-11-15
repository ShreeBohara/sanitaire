import type { BaseLayoutProps } from 'fumadocs-ui/layouts/shared';

export const siteName = 'Sanitaire';
export const tagline = 'Containment for AI agent swarms';

export function baseOptions(): BaseLayoutProps {
  return {
    nav: {
      title: <span className="font-semibold">{siteName}</span>,
    },
  };
}
