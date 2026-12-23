import type { BaseLayoutProps } from 'fumadocs-ui/layouts/shared';

export const siteName = 'Sanitaire';
export const tagline = 'Assume the injection lands. Withhold, revoke, prove.';

export function baseOptions(): BaseLayoutProps {
  return {
    nav: {
      title: <span className="font-semibold">{siteName}</span>,
    },
  };
}
