const DOMAIN_RE = /^(?=.{4,190}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/

const stop = (message) => {
  console.error(message)
  process.exit(1)
}

/**
 * Without settings it runs on this computer, for its own network, and the aliases are `name@localhost`.
 * A public address turns it into the instance of that domain.
 */
export function readConfig(env = process.env) {
  const port = Number(env.PORT) || 8353
  const named = (env.DOMAIN ?? '').trim().toLowerCase()
  const url = (env.PUBLIC_URL ?? '').trim() || (named ? `https://${named}` : `http://localhost:${port}`)
  const site = URL.canParse(url) ? new URL(url) : null
  const local = site?.protocol === 'http:' && site.hostname === 'localhost'
  // Browsers only allow passkeys on https or localhost.
  if (!site || !(site.protocol === 'https:' || local))
    stop('PUBLIC_URL debe empezar por https://. Para usarla solo en tu red, no la pongas.')
  const domain = local ? 'localhost' : named || site.hostname
  if (!local && !DOMAIN_RE.test(domain)) stop('DOMAIN debe ser un dominio, por ejemplo cheritocafe.com')
  return {
    domain,
    publicUrl: site.origin,
    local,
    // Local instances open to the network. Public ones expect an HTTPS proxy on this machine.
    host: env.HOST || (local ? '0.0.0.0' : '127.0.0.1'),
    port,
    dataDir: env.DATA_DIR || 'data',
    trustProxy: env.TRUST_PROXY === '1',
  }
}
