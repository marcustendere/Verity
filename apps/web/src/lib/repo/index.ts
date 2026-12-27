import 'server-only';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createClient } from '@supabase/supabase-js';
import { serverEnv } from '../env';
import type { Actor } from '../session';
import { supabaseServerClient } from '../session';
import { createMemoryStore, emptyData, MemoryRepository, type MemoryData, type MemoryStore } from './memory';
import { SupabaseRepository } from './supabase';
import type { Repository } from './types';

export type { Repository } from './types';

const g = globalThis as unknown as { __verityMemoryStore?: MemoryStore };

/** Shared demo store (survives hot reloads). Persisted to .verity-demo/ in development. */
export function demoStore(): MemoryStore {
  if (g.__verityMemoryStore) return g.__verityMemoryStore;
  const env = serverEnv();
  const dir = join(process.cwd(), '.verity-demo');
  const file = join(dir, 'store.json');
  let initial: MemoryData = emptyData();
  if (env.demoPersist && existsSync(file)) {
    try {
      initial = { ...emptyData(), ...(JSON.parse(readFileSync(file, 'utf8')) as MemoryData) };
    } catch {
      initial = emptyData();
    }
  }
  let timer: ReturnType<typeof setTimeout> | null = null;
  g.__verityMemoryStore = createMemoryStore(initial, (d) => {
    if (!env.demoPersist) return;
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => {
      try {
        mkdirSync(dir, { recursive: true });
        writeFileSync(file, JSON.stringify(d));
      } catch {
        // Read-only filesystem (e.g. serverless): stay in memory.
      }
    }, 150);
  });
  return g.__verityMemoryStore;
}

export async function getRepository(actor: Actor): Promise<Repository> {
  const env = serverEnv();
  if (actor.mode === 'supabase') {
    const db = await supabaseServerClient();
    const admin = env.supabaseServiceRoleKey ? createClient(env.supabaseUrl, env.supabaseServiceRoleKey, { auth: { persistSession: false } }) : null;
    return new SupabaseRepository(db, actor.userId, admin);
  }
  return new MemoryRepository(demoStore(), actor.userId, env.sessionSecret);
}
