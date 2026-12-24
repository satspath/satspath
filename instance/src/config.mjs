const DOMAIN_RE = /^(?=.{4,190}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/

const stop = (message) => {
  console.error(message)
  process.exit(1)
}

export function readConfig(env = process.env) {
  const domain = (env.DOMAIN ?? '').trim().toLowerCase()
  if (!DOMAIN_RE.test(domain)) stop('Falta DOMAIN: el dominio de tus alias, por ejemplo cheritocafe.com')
  const publicUrl = (env.PUBLIC_URL ?? '').trim() || `https://${domain}`
  const url = URL.canParse(publicUrl) ? new URL(publicUrl) : null
  // Browsers only allow passkeys on https or localhost.
  if (!url || !(url.protocol === 'https:' || (url.protocol === 'http:' && url.hostname === 'localhost')))
    stop('PUBLIC_URL debe empezar por https:// (o ser http://localhost para probar)')
  return {
    domain,
    publicUrl: url.origin,
    host: env.HOST || '127.0.0.1',
    port: Number(env.PORT) || 8353,
    dataDir: env.DATA_DIR || 'data',
    trustProxy: env.TRUST_PROXY === '1',
  }
}
