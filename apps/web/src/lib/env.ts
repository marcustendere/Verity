import 'server-only';

/**
 * Server configuration. Secrets are read only here (server-side) and never
 * exposed to the client bundle. See .env.example for every variable.
 */
export type Mode = 'demo' | 'supabase';

const DEV_FALLBACK_SECRET = 'verity-local-demo-secret-do-not-use-in-production';

export function serverEnv() {
  const supabaseUrl = process.env.NEXT_PUBLIC_SUPABASE_URL ?? '';
  const supabaseAnonKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY ?? '';
  const requested = process.env.VERITY_MODE as Mode | undefined;
  const mode: Mode = requested ?? (supabaseUrl && supabaseAnonKey ? 'supabase' : 'demo');
  const sessionSecret = process.env.VERITY_SESSION_SECRET || DEV_FALLBACK_SECRET;
  return {
    mode,
    isProduction: process.env.NODE_ENV === 'production',
    supabaseUrl,
    supabaseAnonKey,
    supabaseServiceRoleKey: process.env.SUPABASE_SERVICE_ROLE_KEY ?? '',
    sessionSecret,
    usingFallbackSecret: sessionSecret === DEV_FALLBACK_SECRET,
    aiProvider: process.env.AI_PROVIDER ?? '',
    aiApiKey: process.env.AI_API_KEY ?? '',
    aiBaseUrl: process.env.AI_BASE_URL ?? 'https://api.openai.com/v1',
    aiModel: process.env.AI_MODEL ?? 'gpt-4o-mini',
    urlIntelligenceApiKey: process.env.URL_INTELLIGENCE_API_KEY ?? '',
    adminUserIds: (process.env.VERITY_ADMIN_USER_IDS ?? '').split(',').map((s) => s.trim()).filter(Boolean),
    demoPersist: process.env.VERITY_DEMO_PERSIST ? process.env.VERITY_DEMO_PERSIST === '1' : process.env.NODE_ENV !== 'production',
    appVersion: process.env.npm_package_version ?? '0.1.0',
  };
}
export type ServerEnv = ReturnType<typeof serverEnv>;
