// Loads the SDK's DNSSEC validator outside a page. The generated bindings expect a browser Window to
// reach fetch(), so the names they look for point at the global scope. Nothing else is emulated.
export function prepareScope(scope = globalThis) {
  scope.window ??= scope
  scope.self ??= scope
  scope.Window ??= class {
    static [Symbol.hasInstance](value) {
      return value === scope
    }
  }
}

/** `module` is a WebAssembly.Module (Worker), or a function that reads its bytes (Node). */
export function sdkLoader(importSdk, module) {
  let loading
  return () =>
    (loading ??= (async () => {
      prepareScope()
      const sdk = await importSdk()
      sdk.initSync({ module: typeof module === 'function' ? await module() : module })
      return sdk
    })())
}
