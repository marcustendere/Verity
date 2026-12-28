import type { Metadata, Viewport } from 'next';
import Link from 'next/link';
import type { ReactNode } from 'react';
import { cssVariables } from '@verity/ui';
import { BottomNav, DesktopNav } from '@/components/Nav';
import { OfflineBanner } from '@/components/ui';
import { serverEnv } from '@/lib/env';
import './globals.css';

export const metadata: Metadata = {
  title: { default: 'VERITY — check it before you trust it', template: '%s · VERITY' },
  description: 'Personal fraud protection: check suspicious messages and links, get a recovery plan, and keep your evidence safe. UK-first.',
};

export const viewport: Viewport = { themeColor: '#0B1B2E', width: 'device-width', initialScale: 1 };

export const dynamic = 'force-dynamic';

export default function RootLayout({ children }: { children: ReactNode }) {
  const env = serverEnv();
  return (
    <html lang="en-GB">
      <head>
        <style dangerouslySetInnerHTML={{ __html: cssVariables() }} />
      </head>
      <body>
        <a href="#main" className="skip-link">Skip to content</a>
        <header className="topbar">
          <div className="topbar-inner">
            <Link href="/" className="brand" aria-label="VERITY home">
              <span className="brand-mark" aria-hidden>V</span>
              VERITY
            </Link>
            <DesktopNav />
            <span className="spacer" />
            <Link href="/check" className="btn btn-primary btn-sm" aria-label="Check something suspicious"><span className="hide-mobile">Check something suspicious</span><span className="show-mobile">Check</span></Link>
          </div>
        </header>
        {env.mode === 'demo' && (
          <div className="banner banner-demo" role="note">
            Demo mode: your data is stored temporarily on this server for testing. Sample radar items are clearly marked as demo data.
          </div>
        )}
        <OfflineBanner />
        <main id="main" className="main" tabIndex={-1}>
          {children}
        </main>
        <footer className="footer">
          <p>
            VERITY gives guidance based on the evidence it can see. It never contacts your bank, moves money or changes your accounts.
            In an emergency call 999. <Link href="/about">How VERITY works</Link> · <Link href="/settings">Privacy &amp; data</Link>
          </p>
        </footer>
        <BottomNav />
      </body>
    </html>
  );
}
