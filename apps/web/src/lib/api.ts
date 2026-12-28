import 'server-only';
import { NextResponse } from 'next/server';
import { z, type ZodType } from 'zod';
import { correlationId, createRateLimiter } from '@verity/security';
import { getActor, type Actor } from './session';
import { getRepository, type Repository } from './repo';
import { log } from './logger';

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public fields?: Record<string, string[]>, public headers?: Record<string, string>) {
    super(message);
  }
}

export const notFound = (what = 'Item') => new ApiError(404, 'not_found', `${what} not found.`);

type RL = ReturnType<typeof createRateLimiter>;
const g = globalThis as unknown as { __verityLimiters?: Record<string, RL> };
g.__verityLimiters ??= {};
export function limiter(name: string, capacity: number, refillPerMinute: number): RL {
  return (g.__verityLimiters![name] ??= createRateLimiter({ capacity, refillPerMinute }));
}

export function enforceRateLimit(rl: RL, key: string) {
  const r = rl.consume(key);
  if (!r.allowed) {
    throw new ApiError(429, 'rate_limited', `Too many requests. Please wait ${r.retryAfterSeconds} seconds and try again.`, undefined, { 'retry-after': String(r.retryAfterSeconds) });
  }
}

export interface Ctx {
  actor: Actor;
  repo: Repository;
  correlationId: string;
  req: Request;
}

/**
 * Wraps a route handler with: authentication, correlation IDs, request-size
 * limits, safe error responses (no stack traces) and structured logging.
 */
export function route<P = Record<string, string>>(
  handler: (ctx: Ctx, params: P) => Promise<Response | unknown>,
  opts: { auth?: 'required' | 'create'; maxBodyBytes?: number; admin?: boolean } = {},
) {
  return async (req: Request, context: { params: Promise<P> }) => {
    const cid = correlationId();
    const started = Date.now();
    try {
      const len = Number(req.headers.get('content-length') ?? '0');
      if (len > (opts.maxBodyBytes ?? 64 * 1024)) throw new ApiError(413, 'payload_too_large', 'That request is too large.');
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        // CSRF defence-in-depth: same-origin requests only for state-changing calls.
        const origin = req.headers.get('origin');
        if (origin && new URL(origin).host !== new URL(req.url).host && req.headers.get('x-forwarded-host') !== new URL(origin).host) {
          throw new ApiError(403, 'forbidden_origin', 'Cross-site requests are not allowed.');
        }
      }
      const actor = await getActor({ create: opts.auth === 'create' });
      if (!actor) throw new ApiError(401, 'unauthenticated', 'Please sign in to continue.');
      if (opts.admin && !actor.isAdmin) throw new ApiError(403, 'forbidden', 'You do not have access to this area.');
      const repo = await getRepository(actor);
      const params = (await context.params) ?? ({} as P);
      const out = await handler({ actor, repo, correlationId: cid, req }, params);
      const res = out instanceof Response ? out : NextResponse.json(out ?? { ok: true });
      res.headers.set('x-correlation-id', cid);
      res.headers.set('cache-control', 'no-store');
      log('info', 'api.request', { method: req.method, path: new URL(req.url).pathname, status: res.status, ms: Date.now() - started, cid });
      return res;
    } catch (err) {
      const e = err instanceof ApiError ? err : null;
      const status = e?.status ?? 500;
      if (!e) log('error', 'api.error', { cid, path: new URL(req.url).pathname, name: (err as Error)?.name, message: (err as Error)?.message });
      const res = NextResponse.json(
        { error: { code: e?.code ?? 'internal_error', message: e?.message ?? 'Something went wrong on our side. Please try again.', correlationId: cid, ...(e?.fields ? { fields: e.fields } : {}) } },
        { status, headers: { 'x-correlation-id': cid, 'cache-control': 'no-store', ...(e?.headers ?? {}) } },
      );
      return res;
    }
  };
}

/** Public origin for links we generate (invitations, signed URLs). Prefers NEXT_PUBLIC_APP_URL. */
export function publicOrigin(req: Request): string {
  const configured = process.env.NEXT_PUBLIC_APP_URL;
  if (configured) return configured.replace(/\/$/, '');
  const host = req.headers.get('x-forwarded-host') ?? req.headers.get('host');
  const proto = req.headers.get('x-forwarded-proto') ?? new URL(req.url).protocol.replace(':', '');
  return host ? `${proto}://${host}` : new URL(req.url).origin;
}

export async function parseJson<T extends ZodType>(req: Request, schema: T): Promise<z.output<T>> {
  let body: unknown;
  try {
    body = await req.json();
  } catch {
    throw new ApiError(400, 'invalid_json', 'The request body must be valid JSON.');
  }
  const parsed = schema.safeParse(body);
  if (!parsed.success) {
    const fields: Record<string, string[]> = {};
    for (const issue of parsed.error.issues) (fields[issue.path.join('.') || '_'] ??= []).push(issue.message);
    throw new ApiError(422, 'validation_failed', parsed.error.issues[0]?.message ?? 'Please check your input.', fields);
  }
  return parsed.data;
}
