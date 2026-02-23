/**
 * @module
 * Rate Limiter Middleware for Hono.
 */

import type { Context } from '../../context'
import { HTTPException } from '../../http-exception'
import type { MiddlewareHandler } from '../../types'

export type RateLimiterOptions = {
  /**
   * The time window in milliseconds.
   * @default 60_000
   */
  windowMs?: number
  /**
   * The maximum number of requests allowed per window per key.
   * @default 10
   */
  limit?: number
  /**
   * A function to generate a key for each request.
   * Defaults to the client IP address derived from the `X-Forwarded-For` or `X-Real-IP` headers.
   */
  keyGenerator?: (c: Context) => string | Promise<string>
  /**
   * A function called when the rate limit is exceeded.
   * If not provided, a `429 Too Many Requests` HTTP exception is thrown.
   */
  onError?: (c: Context) => Response | Promise<Response>
  /**
   * A function that determines whether to skip rate limiting for a request.
   * Return `true` to bypass rate limiting.
   */
  skip?: (c: Context) => boolean | Promise<boolean>
}

type StoreEntry = {
  count: number
  resetTime: number
}

/**
 * Rate Limiter Middleware for Hono.
 *
 * Limits requests per key (by default, per client IP address) using a fixed
 * window algorithm. Rate-limit headers (`RateLimit-Limit`, `RateLimit-Remaining`,
 * `RateLimit-Reset`) are added to every response.
 *
 * @see {@link https://hono.dev/docs/middleware/builtin/rate-limiter}
 *
 * @param {RateLimiterOptions} [options] - The options for the rate limiter middleware.
 * @param {number} [options.windowMs=60000] - The time window in milliseconds.
 * @param {number} [options.limit=10] - The maximum number of requests allowed per window.
 * @param {(c: Context) => string | Promise<string>} [options.keyGenerator] - A function to generate a unique key per request.
 * @param {(c: Context) => Response | Promise<Response>} [options.onError] - A function called when the rate limit is exceeded.
 * @param {(c: Context) => boolean | Promise<boolean>} [options.skip] - A function to bypass rate limiting for specific requests.
 * @returns {MiddlewareHandler} The middleware handler function.
 *
 * @example
 * ```ts
 * const app = new Hono()
 *
 * app.use(
 *   '/api/*',
 *   rateLimiter({
 *     windowMs: 60_000, // 1 minute
 *     limit: 100,       // 100 requests per minute
 *   })
 * )
 *
 * app.get('/api/hello', (c) => c.json({ message: 'Hello!' }))
 * ```
 */
export const rateLimiter = (options?: RateLimiterOptions): MiddlewareHandler => {
  const windowMs = options?.windowMs ?? 60_000
  const limit = options?.limit ?? 10
  const keyGenerator =
    options?.keyGenerator ??
    ((c: Context) =>
      c.req.header('x-forwarded-for')?.split(',')[0].trim() ??
      c.req.header('x-real-ip') ??
      'unknown')
  const onError = options?.onError
  const skip = options?.skip

  const store = new Map<string, StoreEntry>()

  return async function rateLimiter(c, next) {
    if (skip && (await skip(c))) {
      await next()
      return
    }

    const key = await keyGenerator(c)
    const now = Date.now()

    let entry = store.get(key)
    if (!entry || now >= entry.resetTime) {
      entry = { count: 0, resetTime: now + windowMs }
      store.set(key, entry)
    }

    entry.count++

    const remaining = Math.max(0, limit - entry.count)
    const resetSeconds = Math.ceil(entry.resetTime / 1000)

    if (entry.count > limit) {
      c.header('RateLimit-Limit', String(limit))
      c.header('RateLimit-Remaining', '0')
      c.header('RateLimit-Reset', String(resetSeconds))

      if (onError) {
        const response = await onError(c)
        return response
      }

      throw new HTTPException(429, { message: 'Too Many Requests' })
    }

    await next()

    c.header('RateLimit-Limit', String(limit))
    c.header('RateLimit-Remaining', String(remaining))
    c.header('RateLimit-Reset', String(resetSeconds))
  }
}
