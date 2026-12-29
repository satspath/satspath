// The DNSSEC validator for scripts and tests. The Worker loads its own copy of the module.
import { readFile } from 'node:fs/promises'
import { sdkLoader } from './dnssec-sdk.mjs'

export const nodeSdk = sdkLoader(
  () => import('@satspath/wasm/signed-profile'),
  () => readFile(new URL('satspath_wasm_bg.wasm', import.meta.resolve('@satspath/wasm/signed-profile'))),
)
