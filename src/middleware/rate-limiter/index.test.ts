import { Hono } from '../../hono'
import { rateLimiter } from '.'

describe('Rate Limiter Middleware', () => {
  it('allows requests up to the limit and blocks on limit+1', async () => {
    const app = new Hono()
    app.use('/', rateLimiter({ limit: 3, windowMs: 60_000 }))
    app.get('/', (c) => c.text('OK'))

    const headers = { 'x-forwarded-for': '1.2.3.4' }

    for (let i = 0; i < 3; i++) {
      const res = await app.request('/', { headers })
      expect(res.status).toBe(200)
    }

    const res = await app.request('/', { headers })
    expect(res.status).toBe(429)
  })

  it('tracks RateLimit-Remaining correctly', async () => {
    const app = new Hono()
    app.use('/', rateLimiter({ limit: 3, windowMs: 60_000 }))
    app.get('/', (c) => c.text('OK'))

    const headers = { 'x-forwarded-for': '10.0.0.1' }

    const res1 = await app.request('/', { headers })
    expect(res1.headers.get('RateLimit-Limit')).toBe('3')
    expect(res1.headers.get('RateLimit-Remaining')).toBe('2')

    const res2 = await app.request('/', { headers })
    expect(res2.headers.get('RateLimit-Remaining')).toBe('1')

    const res3 = await app.request('/', { headers })
    expect(res3.headers.get('RateLimit-Remaining')).toBe('0')
  })

  it('sets RateLimit-Reset header as a Unix timestamp in seconds', async () => {
    const now = Date.now()
    const windowMs = 60_000

    const app = new Hono()
    app.use('/', rateLimiter({ limit: 10, windowMs }))
    app.get('/', (c) => c.text('OK'))

    const res = await app.request('/', { headers: { 'x-forwarded-for': '2.2.2.2' } })
    const reset = Number(res.headers.get('RateLimit-Reset'))
    expect(reset).toBeGreaterThanOrEqual(Math.ceil(now / 1000))
    expect(reset).toBeLessThanOrEqual(Math.ceil((now + windowMs) / 1000) + 1)
  })

  it('uses custom keyGenerator', async () => {
    const app = new Hono()
    app.use(
      '/',
      rateLimiter({
        limit: 2,
        windowMs: 60_000,
        keyGenerator: (c) => c.req.header('x-user-id') ?? 'anon',
      })
    )
    app.get('/', (c) => c.text('OK'))

    // User A gets their own limit
    const headersA = { 'x-user-id': 'user-a' }
    expect((await app.request('/', { headers: headersA })).status).toBe(200)
    expect((await app.request('/', { headers: headersA })).status).toBe(200)
    expect((await app.request('/', { headers: headersA })).status).toBe(429)

    // User B is tracked independently
    const headersB = { 'x-user-id': 'user-b' }
    expect((await app.request('/', { headers: headersB })).status).toBe(200)
  })

  it('returns custom response via onError when limit is exceeded', async () => {
    const app = new Hono()
    app.use(
      '/',
      rateLimiter({
        limit: 1,
        windowMs: 60_000,
        onError: (c) => {
          return c.json({ error: 'rate limited' }, 429)
        },
      })
    )
    app.get('/', (c) => c.text('OK'))

    const headers = { 'x-forwarded-for': '5.5.5.5' }
    await app.request('/', { headers })

    const res = await app.request('/', { headers })
    expect(res.status).toBe(429)
    const body = await res.json()
    expect(body).toEqual({ error: 'rate limited' })
  })

  it('skip option bypasses rate limiting', async () => {
    const app = new Hono()
    app.use(
      '/',
      rateLimiter({
        limit: 1,
        windowMs: 60_000,
        skip: (c) => c.req.header('x-skip') === 'true',
      })
    )
    app.get('/', (c) => c.text('OK'))

    const skipHeaders = { 'x-forwarded-for': '6.6.6.6', 'x-skip': 'true' }

    // All requests are skipped regardless of count
    for (let i = 0; i < 5; i++) {
      const res = await app.request('/', { headers: skipHeaders })
      expect(res.status).toBe(200)
    }
  })

  it('different IPs are tracked independently', async () => {
    const app = new Hono()
    app.use('/', rateLimiter({ limit: 1, windowMs: 60_000 }))
    app.get('/', (c) => c.text('OK'))

    const res1 = await app.request('/', { headers: { 'x-forwarded-for': '7.7.7.7' } })
    expect(res1.status).toBe(200)

    const res2 = await app.request('/', { headers: { 'x-forwarded-for': '8.8.8.8' } })
    expect(res2.status).toBe(200)

    // First IP is now blocked
    const res3 = await app.request('/', { headers: { 'x-forwarded-for': '7.7.7.7' } })
    expect(res3.status).toBe(429)
  })

  it('resets the counter after the window expires', async () => {
    vi.useFakeTimers()

    const windowMs = 1_000
    const app = new Hono()
    app.use('/', rateLimiter({ limit: 1, windowMs }))
    app.get('/', (c) => c.text('OK'))

    const headers = { 'x-forwarded-for': '9.9.9.9' }

    expect((await app.request('/', { headers })).status).toBe(200)
    expect((await app.request('/', { headers })).status).toBe(429)

    // Advance time past the window
    vi.advanceTimersByTime(windowMs + 1)

    expect((await app.request('/', { headers })).status).toBe(200)

    vi.useRealTimers()
  })

  it('returns 429 headers when limit is exceeded', async () => {
    const app = new Hono()
    app.use('/', rateLimiter({ limit: 1, windowMs: 60_000 }))
    app.get('/', (c) => c.text('OK'))

    const headers = { 'x-forwarded-for': '11.11.11.11' }
    await app.request('/', { headers })

    const res = await app.request('/', { headers })
    expect(res.status).toBe(429)
    expect(res.headers.get('RateLimit-Limit')).toBe('1')
    expect(res.headers.get('RateLimit-Remaining')).toBe('0')
    expect(res.headers.get('RateLimit-Reset')).toBeTruthy()
  })

  it('uses x-real-ip header as fallback when x-forwarded-for is absent', async () => {
    const app = new Hono()
    app.use('/', rateLimiter({ limit: 1, windowMs: 60_000 }))
    app.get('/', (c) => c.text('OK'))

    const headers = { 'x-real-ip': '12.12.12.12' }
    expect((await app.request('/', { headers })).status).toBe(200)
    expect((await app.request('/', { headers })).status).toBe(429)
  })

  it('uses async keyGenerator', async () => {
    const app = new Hono()
    app.use(
      '/',
      rateLimiter({
        limit: 1,
        windowMs: 60_000,
        keyGenerator: async (c) => {
          await Promise.resolve()
          return c.req.header('x-async-key') ?? 'default'
        },
      })
    )
    app.get('/', (c) => c.text('OK'))

    const headers = { 'x-async-key': 'async-user' }
    expect((await app.request('/', { headers })).status).toBe(200)
    expect((await app.request('/', { headers })).status).toBe(429)
  })
})
