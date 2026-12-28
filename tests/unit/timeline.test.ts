import { describe, expect, it } from 'vitest';
import { dedupeTimeline } from '@verity/core';

describe('dedupeTimeline', () => {
  it('shows a Caseworker plan once when both the server event and a client note exist', () => {
    const events = [
      { eventType: 'created', details: {} },
      { eventType: 'caseworker_plan', details: { headline: 'Act quickly: contact your bank' } },
      { eventType: 'note', details: { text: 'Caseworker plan:\nAct quickly: contact your bank\n1. [Now] Call 159' } },
      { eventType: 'note', details: { text: 'Called my bank' } },
    ];
    const out = dedupeTimeline(events);
    expect(out.map((e) => e.eventType)).toEqual(['created', 'caseworker_plan', 'note']);
  });
  it('keeps different plans and ordinary notes', () => {
    const events = [
      { eventType: 'caseworker_plan', details: { headline: 'Plan A' } },
      { eventType: 'caseworker_plan', details: { headline: 'Plan B' } },
      { eventType: 'note', details: { text: 'Caseworker plan is next week' } },
    ];
    expect(dedupeTimeline(events)).toHaveLength(3);
  });
});
