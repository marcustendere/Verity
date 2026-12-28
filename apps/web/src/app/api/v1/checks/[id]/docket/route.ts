import { buildDocket, docketToHtml, docketToMarkdown } from '@verity/core';
import { NextResponse } from 'next/server';
import { notFound, route } from '@/lib/api';

/**
 * Export a saved check's Case Docket. ?format=md (Markdown) or ?format=html
 * (print-friendly HTML; open it and "Save as PDF"). Owner-only via the repository.
 */
export const GET = route<{ id: string }>(async ({ repo, req }, { id }) => {
  const check = await repo.getCheck(id);
  if (!check) throw notFound('Check');
  const d = buildDocket(check.explanation, { checkId: check.id, inputType: check.inputType, createdAt: check.createdAt, preview: check.redactedInput });
  const format = new URL(req.url).searchParams.get('format') === 'html' ? 'html' : 'md';
  await repo.audit('check.docket_export', 'check', id, 'success');
  const body = format === 'html' ? docketToHtml(d) : docketToMarkdown(d);
  return new NextResponse(body, {
    headers: {
      'content-type': format === 'html' ? 'text/html; charset=utf-8' : 'text/markdown; charset=utf-8',
      'content-disposition': `${format === 'html' ? 'inline' : 'attachment'}; filename="${d.reference}.${format}"`,
      'cache-control': 'no-store',
      'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'",
    },
  });
});
