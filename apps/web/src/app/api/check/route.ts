import { route } from '@/lib/api';
import { performScan } from '@/lib/scan';

export const runtime = 'nodejs';

/** Legacy v0 route kept for compatibility; same behaviour as POST /api/v1/scan. */
export const POST = route((ctx) => performScan(ctx), { auth: 'create', maxBodyBytes: 100 * 1024 });
