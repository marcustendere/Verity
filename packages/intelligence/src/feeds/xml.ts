/**
 * Minimal RSS 2.0 / Atom reader for trusted government feeds. No external
 * entities, no DTDs: we only pull text out of a handful of known elements.
 */
export interface FeedEntry {
  title: string;
  link: string;
  published: string | null;
  categories: string[];
  /** Plain text of the description/summary, used ONLY for tagging (never stored or shown). */
  text: string;
}

const ENTITIES: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' };

export function decodeEntities(s: string): string {
  return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e: string) => {
    if (e[0] === '#') {
      const code = e[1]?.toLowerCase() === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return Number.isFinite(code) && code > 0 && code < 0x110000 ? String.fromCodePoint(code) : m;
    }
    return ENTITIES[e.toLowerCase()] ?? m;
  });
}

function inner(block: string, tag: string): string | null {
  const re = new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)</${tag}>`, 'i');
  const m = re.exec(block);
  if (!m) return null;
  let v = m[1]!.trim();
  const cdata = /^<!\[CDATA\[([\s\S]*?)\]\]>$/.exec(v);
  if (cdata) v = cdata[1]!;
  return v;
}

export function stripTags(html: string): string {
  return decodeEntities(decodeEntities(html).replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
}

export function parseFeed(xml: string): FeedEntry[] {
  if (/<!ENTITY/i.test(xml)) throw new Error('feed declares entities; refusing to parse');
  const out: FeedEntry[] = [];
  const isAtom = /<feed[\s>]/i.test(xml) && !/<rss[\s>]/i.test(xml);
  const blocks = xml.match(isAtom ? /<entry[\s>][\s\S]*?<\/entry>/gi : /<item[\s>][\s\S]*?<\/item>/gi) ?? [];
  for (const b of blocks) {
    const title = stripTags(inner(b, 'title') ?? '');
    const atomLink = isAtom ? /<link[^>]*href="([^"]+)"/i.exec(b) : null;
    const link = isAtom ? (atomLink ? decodeEntities(atomLink[1]!) : '') : decodeEntities((inner(b, 'link') ?? '').trim());
    const published = (isAtom ? inner(b, 'updated') ?? inner(b, 'published') : inner(b, 'pubDate') ?? inner(b, 'dc:date'))?.trim() ?? null;
    const categories = [...b.matchAll(/<category(?:\s[^>]*term="([^"]+)")?[^>]*>(?:([\s\S]*?)<\/category>)?/gi)]
      .map((m) => stripTags(m[1] ?? m[2] ?? ''))
      .filter(Boolean);
    const text = stripTags(inner(b, isAtom ? 'summary' : 'description') ?? inner(b, 'content') ?? '');
    if (title && /^https:\/\//.test(link)) out.push({ title, link, published: published ? toIso(published) : null, categories, text });
  }
  return out;
}

export function toIso(s: string): string | null {
  // FCA feeds use "Thursday, December 24, 2026 - 10:00" (UK local time; treated as UTC, at most 1h off in BST).
  const fixed = /^\w+, \w+ \d{1,2}, \d{4} - \d{1,2}:\d{2}$/.test(s.trim()) ? `${s.trim().replace(' - ', ' ')} UTC` : s;
  const d = new Date(fixed);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}
