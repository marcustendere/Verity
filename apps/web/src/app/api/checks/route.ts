import { route } from '@/lib/api';

export const GET = route(async ({ repo }) => ({ checks: await repo.listChecks(100) }), { auth: 'create' });
