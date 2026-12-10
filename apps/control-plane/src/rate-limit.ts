import { createHash } from "node:crypto";
import type { Pool } from "pg";

export interface RateLimitInput {
  key: string;
  limit: number;
  windowSeconds: number;
}

export interface RateLimitDecision {
  allowed: boolean;
  remaining: number;
  retryAfterSeconds: number;
}

export interface RateLimiter {
  consume(input: RateLimitInput): Promise<RateLimitDecision>;
}

/** Shared PostgreSQL fixed-window limiter. Only a SHA-256 bucket key is persisted. */
export class PostgresRateLimiter implements RateLimiter {
  constructor(private readonly pool: Pool) {}

  async consume(input: RateLimitInput): Promise<RateLimitDecision> {
    if (!Number.isSafeInteger(input.limit) || input.limit < 1 || !Number.isSafeInteger(input.windowSeconds) || input.windowSeconds < 1) {
      throw new TypeError("Rate limit must use positive integer limits and windows");
    }
    const bucketKey = createHash("sha256").update(input.key, "utf8").digest("hex");
    const result = await this.pool.query<{ request_count: number; window_started_at: Date }>(
      `INSERT INTO client_rate_limit_buckets (bucket_key, window_started_at, request_count, updated_at)
       VALUES ($1, now(), 1, now())
       ON CONFLICT (bucket_key) DO UPDATE SET
         request_count = CASE
           WHEN client_rate_limit_buckets.window_started_at <= now() - ($2::integer * interval '1 second') THEN 1
           ELSE client_rate_limit_buckets.request_count + 1
         END,
         window_started_at = CASE
           WHEN client_rate_limit_buckets.window_started_at <= now() - ($2::integer * interval '1 second') THEN now()
           ELSE client_rate_limit_buckets.window_started_at
         END,
         updated_at = now()
       RETURNING request_count, window_started_at`,
      [bucketKey, input.windowSeconds],
    );
    const row = result.rows[0];
    if (!row) throw new Error("Rate limiter did not return its updated bucket");
    const retryAfterSeconds = Math.max(1, Math.ceil((row.window_started_at.getTime() + input.windowSeconds * 1000 - Date.now()) / 1000));
    return {
      allowed: row.request_count <= input.limit,
      remaining: Math.max(0, input.limit - row.request_count),
      retryAfterSeconds,
    };
  }
}
