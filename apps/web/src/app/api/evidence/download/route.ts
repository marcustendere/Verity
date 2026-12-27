import { NextResponse } from 'next/server';
import { verifyToken } from '@verity/security';
import { serverEnv } from '@/lib/env';
import { demoStore } from '@/lib/repo';
import { readBlob } from '@/lib/repo/memory';

export const runtime = 'nodejs';

/** Demo-mode signed download. Supabase mode uses Storage signed URLs instead. */
export async function GET(req: Request) {
  const env = serverEnv();
  if (env.mode !== 'demo') return NextResponse.json({ error: { code: 'not_found', message: 'Not found.' } }, { status: 404 });
  const token = new URL(req.url).searchParams.get('token') ?? '';
  const payload = await verifyToken<{ eid: string; uid: string }>(token, env.sessionSecret);
  if (!payload) return NextResponse.json({ error: { code: 'link_expired', message: 'This download link has expired. Go back and try again.' } }, { status: 403 });
  const store = demoStore();
  const item = store.data.evidence.find((e) => e.id === payload.eid && e.ownerId === payload.uid && !e.deletedAt);
  const bytes = item ? readBlob(store, item.storagePath) : null;
  if (!item || !bytes) return NextResponse.json({ error: { code: 'not_found', message: 'Not found.' } }, { status: 404 });
  return new Response(bytes as unknown as BodyInit, {
    headers: {
      'content-type': item.mediaType,
      'content-disposition': `attachment; filename="${item.fileName.replace(/"/g, '')}"`,
      'cache-control': 'private, no-store',
      'x-content-type-options': 'nosniff',
      'content-security-policy': "default-src 'none'; sandbox",
    },
  });
}
