import { route } from '@/lib/api';

export const GET = route(async ({ repo }) => {
  const data = await repo.exportAll();
  await repo.audit('account.export', 'account', null, 'success');
  return new Response(JSON.stringify(data, null, 2), {
    headers: { 'content-type': 'application/json; charset=utf-8', 'content-disposition': 'attachment; filename="verity-my-data.json"' },
  });
});
