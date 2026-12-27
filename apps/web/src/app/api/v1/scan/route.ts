import { route } from '@/lib/api';
import { performScan } from '@/lib/scan';

export const runtime = 'nodejs';

export const POST = route((ctx) => performScan(ctx), { auth: 'create', maxBodyBytes: 100 * 1024 });
