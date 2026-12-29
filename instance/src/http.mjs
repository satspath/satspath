/** `code` is safe to show. Details of providers and networks never leave the server. */
export class AppError extends Error {
  constructor(code, status = 400) {
    super(code)
    this.code = code
    this.status = status
  }
}
export const fail = (code, status) => {
  throw new AppError(code, status)
}

/** Reads a small JSON answer. Redirects are refused, never followed. */
export async function readJson(response, max = 64_000) {
  if (response.status >= 300 && response.status < 400) throw new Error('redirect')
  let size = 0
  const parts = []
  for await (const part of response.body ?? []) {
    size += part.length
    if (size > max) throw new Error('size')
    parts.push(part)
  }
  return JSON.parse(Buffer.concat(parts).toString('utf8'))
}

/** At most `limit` calls per minute for each key. */
export function rateLimiter(now = Date.now) {
  let windows = new Map()
  let started = 0
  return (key, limit) => {
    if (now() - started >= 60_000) {
      windows = new Map()
      started = now()
    }
    const count = (windows.get(key) ?? 0) + 1
    windows.set(key, count)
    if (count > limit) fail('rate_limited', 429)
  }
}
