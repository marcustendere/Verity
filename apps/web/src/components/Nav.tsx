'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { Icon } from './Icon';

const DESKTOP = [
  { href: '/', label: 'Home' },
  { href: '/check', label: 'Scan' },
  { href: '/incidents', label: 'Cases' },
  { href: '/rescue', label: 'Payment Rescue' },
  { href: '/radar', label: 'Scam Radar' },
  { href: '/family', label: 'Family' },
  { href: '/learn', label: 'Learn' },
  { href: '/more', label: 'More' },
];
const MOBILE = [
  { href: '/', label: 'Home', icon: 'home' },
  { href: '/incidents', label: 'Cases', icon: 'cases' },
  { href: '/check', label: 'Scan', icon: 'scan', primary: true },
  { href: '/rescue', label: 'Rescue', icon: 'rescue' },
  { href: '/more', label: 'More', icon: 'more' },
];

function isActive(path: string, href: string) {
  return href === '/' ? path === '/' : path === href || path.startsWith(`${href}/`);
}

export function DesktopNav() {
  const path = usePathname() ?? '/';
  return (
    <nav className="desktop-nav" aria-label="Main">
      {DESKTOP.map((l) => (
        <Link key={l.href} href={l.href} aria-current={isActive(path, l.href) ? 'page' : undefined}>
          {l.label}
        </Link>
      ))}
    </nav>
  );
}

export function BottomNav() {
  const path = usePathname() ?? '/';
  return (
    <nav className="bottom-nav" aria-label="Main">
      {MOBILE.map((l) => (
        <Link key={l.href} href={l.href} aria-current={isActive(path, l.href) ? 'page' : undefined} className={l.primary ? 'check-tab' : undefined}>
          <span className="icon" aria-hidden><Icon name={l.icon} /></span>
          {l.label}
        </Link>
      ))}
    </nav>
  );
}
