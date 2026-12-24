// For whoever controls the server and lost every passkey: prints a new link for the admin.
import { createApp } from './app.mjs'
import { readConfig } from './config.mjs'
import { openStore } from './store.mjs'

const config = readConfig()
const store = openStore(config.dataDir)
console.log(createApp({ ...config, store }).setupLink())
store.close()
