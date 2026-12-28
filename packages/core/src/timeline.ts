/**
 * Timeline helpers shared by web and mobile.
 *
 * A Caseworker plan can reach an incident twice: once as the server's
 * 'caseworker_plan' event and once as a 'note' posted when the user saved the
 * plan from the client. The timeline shows each plan once.
 */
export interface TimelineEventLike {
  eventType: string;
  details: unknown;
}

function planHeadline(e: TimelineEventLike): string | null {
  const d = (e.details ?? {}) as Record<string, unknown>;
  if (e.eventType === 'caseworker_plan') return String(d.headline ?? '').trim().toLowerCase();
  if (e.eventType === 'note' && typeof d.text === 'string' && /^caseworker plan:/i.test(d.text)) {
    const firstLine = d.text.replace(/^caseworker plan:\s*/i, '').split('\n')[0] ?? '';
    return firstLine.trim().toLowerCase();
  }
  return null;
}

/** Keeps the first occurrence of each Caseworker plan (by headline); preserves order otherwise. */
export function dedupeTimeline<T extends TimelineEventLike>(events: T[]): T[] {
  const seen = new Set<string>();
  return events.filter((e) => {
    const h = planHeadline(e);
    if (h === null) return true;
    if (seen.has(h)) return false;
    seen.add(h);
    return true;
  });
}
