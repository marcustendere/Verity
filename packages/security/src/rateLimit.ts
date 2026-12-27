/**
 * Token-bucket rate limiter. The in-memory store is suitable for a single
 * instance and local/demo use; in production plug a shared store (e.g. Redis
 * / Upstash / Postgres) behind the same interface.
 */
export interface RateLimitStore {
  get(key: string): { tokens: number; updatedAt: number } | undefined;
  set(key: string, value: { tokens: number; updatedAt: number }): void;
}

export class MemoryRateLimitStore implements RateLimitStore {
  private map = new Map<string, { tokens: number; updatedAt: number }>();
  get(key: string) {
    return this.map.get(key);
  }
  set(key: string, value: { tokens: number; updatedAt: number }) {
    if (this.map.size > 50_000) this.map.clear();
    this.map.set(key, value);
  }
}

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterSeconds: number;
}

export function createRateLimiter(opts: { capacity: number; refillPerMinute: number; store?: RateLimitStore; now?: () => number }) {
  const store = opts.store ?? new MemoryRateLimitStore();
  const now = opts.now ?? (() => Date.now());
  return {
    consume(key: string, cost = 1): RateLimitResult {
      const t = now();
      const cur = store.get(key) ?? { tokens: opts.capacity, updatedAt: t };
      const refill = ((t - cur.updatedAt) / 60_000) * opts.refillPerMinute;
      const tokens = Math.min(opts.capacity, cur.tokens + refill);
      if (tokens < cost) {
        store.set(key, { tokens, updatedAt: t });
        const needed = cost - tokens;
        return { allowed: false, remaining: Math.floor(tokens), retryAfterSeconds: Math.ceil((needed / opts.refillPerMinute) * 60) };
      }
      store.set(key, { tokens: tokens - cost, updatedAt: t });
      return { allowed: true, remaining: Math.floor(tokens - cost), retryAfterSeconds: 0 };
    },
  };
}
