/**
 * VERITY intelligence refresh: bounded pipeline of jobs
 *   ingest → ct_watch → enrich → cluster → scenario_rank → expire
 *
 * Usage:
 *   pnpm intel:refresh [--schedule=fast|hourly|bihourly|all] [--jobs=ingest,ct_watch,...]
 *                      [--dry-run] [--ct-tiles=64] [--report=path.json] [--jev-keyless]
 *
 * Storage: Supabase when SUPABASE_URL (or NEXT_PUBLIC_SUPABASE_URL) and
 * SUPABASE_SERVICE_ROLE_KEY are set; otherwise a local cache in
 * .verity-intel-cache/ (gitignored). Third-party feed data is never committed.
 * Logs print counts and statuses only, never indicator values.
 */
import { writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { adaptersFor, FileIntelStore, JevRanker, PIPELINE, runPipeline, SupabaseIntelStore, type IntelStore, type JobName, type RefreshSchedule } from '@verity/intelligence';

const args = Object.fromEntries(process.argv.slice(2).map((a) => {
  const [k, v] = a.replace(/^--/, '').split('=');
  return [k, v ?? 'true'];
})) as Record<string, string>;

const schedule = (args.schedule ?? 'all') as RefreshSchedule;
const jobs = (args.jobs ? args.jobs.split(',') : PIPELINE) as JobName[];
const dryRun = args['dry-run'] === 'true';
const env = process.env;
const supabaseUrl = env.SUPABASE_URL || env.NEXT_PUBLIC_SUPABASE_URL || '';
const serviceKey = env.SUPABASE_SERVICE_ROLE_KEY || '';
const cacheDir = resolve(env.VERITY_INTEL_CACHE_DIR || join(process.cwd(), '.verity-intel-cache'));

const store: IntelStore = supabaseUrl && serviceKey ? new SupabaseIntelStore(supabaseUrl, serviceKey) : new FileIntelStore(join(cacheDir, 'store.json'));
const jev = env.TYPESAFE_API_KEY || args['jev-keyless'] === 'true' ? new JevRanker({ apiKey: env.TYPESAFE_API_KEY, allowKeyless: args['jev-keyless'] === 'true', timeoutMs: 90_000 }) : null;

console.info(`[intel] store=${store instanceof SupabaseIntelStore ? 'supabase' : 'local-cache'} schedule=${schedule} jobs=${jobs.join(',')} dryRun=${dryRun} jev=${jev ? 'on' : 'off'}`);
const started = new Date();
const results = await runPipeline({ store, env, now: () => new Date(), adapters: adaptersFor(schedule), jev, ctTiles: Number(args['ct-tiles'] ?? 64), dryRun, log: (l) => console.info(l) }, jobs);
const summary = { startedAt: started.toISOString(), finishedAt: new Date().toISOString(), schedule, dryRun, store: store instanceof SupabaseIntelStore ? 'supabase' : 'local-cache', results };
if (args.report) writeFileSync(args.report, JSON.stringify(summary, null, 2));
const failed = results.filter((r) => r.outcome === 'error');
if (failed.length) console.info(`[intel] ${failed.length} job(s) reported errors: ${failed.map((f) => f.job).join(', ')}`);
// Feed outages must not fail the schedule; a crash in our own code would have thrown above.
process.exit(0);
