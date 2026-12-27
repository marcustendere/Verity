import type { Verdict } from '@verity/core';

/**
 * VERITY design tokens — shared by web (CSS variables) and mobile (StyleSheet).
 * Calm navy / teal / neutral palette. All text/background pairs used together
 * meet WCAG 2.2 AA contrast (see tests/unit/ui-tokens.test.ts).
 */
export const colors = {
  navy900: '#0B1B2E',
  navy800: '#11263F',
  navy700: '#1A3556',
  navy600: '#28496F',
  teal700: '#0B6B66',
  teal600: '#0E7F79',
  teal500: '#14A098',
  teal100: '#D9F1EE',
  teal50: '#EEF8F6',
  sand50: '#F7F6F2',
  white: '#FFFFFF',
  ink: '#0F1C2B',
  slate700: '#3A4A5C',
  slate600: '#4E5D6E',
  slate300: '#C5CDD6',
  slate200: '#DDE3E9',
  slate100: '#EDF1F4',
  // Verdict tones: restrained, never full-screen red.
  dangerBg: '#FBEDEC',
  dangerFg: '#8E2A22',
  dangerBorder: '#E9B9B4',
  warningBg: '#FDF4E3',
  warningFg: '#7A4E06',
  warningBorder: '#EED39A',
  neutralBg: '#EEF1F6',
  neutralFg: '#334A66',
  neutralBorder: '#C8D3E2',
  calmBg: '#E8F5F1',
  calmFg: '#11594F',
  calmBorder: '#AFDCCF',
  focus: '#14A098',
} as const;

export const space = { xxs: 4, xs: 8, sm: 12, md: 16, lg: 24, xl: 32, xxl: 48 } as const;
export const radius = { sm: 8, md: 12, lg: 16, xl: 24, pill: 999 } as const;
export const font = {
  family: "'Inter', 'Segoe UI', system-ui, -apple-system, 'Helvetica Neue', Arial, sans-serif",
  size: { xs: 12, sm: 14, md: 16, lg: 18, xl: 22, xxl: 28, display: 36 },
  weight: { regular: 400, medium: 500, semibold: 600, bold: 700 },
  lineHeight: 1.5,
} as const;

export const verdictTone: Record<Verdict, { bg: string; fg: string; border: string; icon: string }> = {
  confirmed_threat: { bg: colors.dangerBg, fg: colors.dangerFg, border: colors.dangerBorder, icon: '⛔' },
  high_risk: { bg: colors.dangerBg, fg: colors.dangerFg, border: colors.dangerBorder, icon: '⚠️' },
  suspicious: { bg: colors.warningBg, fg: colors.warningFg, border: colors.warningBorder, icon: '⚠️' },
  no_known_threat: { bg: colors.calmBg, fg: colors.calmFg, border: colors.calmBorder, icon: '✓' },
  unable_to_assess: { bg: colors.neutralBg, fg: colors.neutralFg, border: colors.neutralBorder, icon: '❔' },
};

/** Generates the CSS custom properties consumed by the web app's stylesheet. */
export function cssVariables(): string {
  const lines: string[] = [];
  for (const [k, v] of Object.entries(colors)) lines.push(`--c-${k}: ${v};`);
  for (const [k, v] of Object.entries(space)) lines.push(`--s-${k}: ${v}px;`);
  for (const [k, v] of Object.entries(radius)) lines.push(`--r-${k}: ${v}px;`);
  lines.push(`--font: ${font.family};`);
  return `:root{${lines.join('')}}`;
}

/** WCAG relative-luminance contrast ratio. */
export function contrastRatio(hexA: string, hexB: string): number {
  const lum = (hex: string) => {
    const n = hex.replace('#', '');
    const [r, g, b] = [0, 2, 4].map((i) => parseInt(n.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
    return 0.2126 * r! + 0.7152 * g! + 0.0722 * b!;
  };
  const [l1, l2] = [lum(hexA), lum(hexB)].sort((x, y) => y - x);
  return (l1! + 0.05) / (l2! + 0.05);
}
