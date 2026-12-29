import { createApp } from './app.mjs'
import { dnssecVerifier } from './bip353-dns.mjs'
import { readConfig } from './config.mjs'
import { nodeSdk } from './dnssec-sdk-node.mjs'
import { openStore } from './store.mjs'

const config = readConfig()
const store = openStore(config.dataDir)
const app = createApp({ ...config, store, verifyDns: dnssecVerifier(nodeSdk) })

const tidy = () => {
  store.prune(Date.now())
  app.dns.refresh().catch(() => console.error('dns: no se pudo actualizar'))
}
tidy()
const timer = setInterval(tidy, 60 * 60_000)

app.server.listen(config.port, config.host, () => {
  console.log(`SatsPath en ${config.publicUrl}. Tus alias terminan en @${config.domain}`)
  if (config.local) console.log('Solo funciona en tu red. Para publicarla, mira README.md')
  if (app.needsSetup()) console.log(`\nAbre este enlace para crear tu passkey (vale 24 horas):\n${app.setupLink()}\n`)
})
for (const signal of ['SIGINT', 'SIGTERM'])
  process.on(signal, () => {
    clearInterval(timer)
    app.server.close(() => {
      store.close()
      process.exit(0)
    })
    app.server.closeIdleConnections()
  })
