/** Text is always set as text, never as HTML. */
export function el(tag, props = {}, ...children) {
  const node = document.createElement(tag)
  for (const [key, value] of Object.entries(props)) {
    if (key.startsWith('on')) node.addEventListener(key.slice(2), value)
    else if (key === 'class') node.className = value
    else if (key in node) node[key] = value
    else node.setAttribute(key, value)
  }
  node.append(...children.flat().filter((child) => child !== null && child !== undefined && child !== false))
  return node
}

export const ERRORS = {
  address_unavailable: 'Esa Lightning Address no responde. Comprueba que esté bien escrita.',
  confirm: 'Confirma con tu passkey.',
  dns_token: 'Cloudflare no acepta ese token. Necesita los permisos Zone:Read y DNS:Edit.',
  dns_unavailable: 'No se pudo hablar con el DNS. Inténtalo de nuevo.',
  dns_zone: 'Ese token no tiene acceso a tu dominio.',
  expired_challenge: 'Pasó demasiado tiempo. Inténtalo de nuevo.',
  invalid_address_btc: 'Esa dirección Bitcoin no es válida.',
  invalid_address_ln: 'Escribe una Lightning Address, por ejemplo nombre@proveedor.com.',
  invalid_amount: 'Ese monto no se puede pagar aquí.',
  invalid_invoice: 'La wallet devolvió una factura que no corresponde al pago.',
  invalid_link: 'Este enlace ya se usó o venció. Pide uno nuevo.',
  invalid_name: 'Usa solo letras sin acento, números y guiones.',
  invalid_offer: 'Esa oferta BOLT12 no es válida.',
  lightning_unavailable: 'Lightning no está disponible ahora.',
  lnbits_admin_key: 'Esa es la clave de administrador, que puede gastar tus fondos. Usa la «Invoice/read key».',
  lnbits_https: 'Fuera de tu red, LNbits debe usar https://.',
  lnbits_key: 'LNbits no reconoce esa clave.',
  lnbits_missing: 'Primero conecta LNbits.',
  lnbits_unavailable: 'LNbits no responde en esa dirección.',
  lnbits_url: 'Escribe la dirección de tu LNbits, por ejemplo https://lnbits.ejemplo.com.',
  login: 'Tu sesión terminó. Entra de nuevo.',
  name_taken: 'Ese alias ya existe.',
  not_found: 'Ese alias no existe o está desactivado.',
  offer_expired: 'Esa oferta BOLT12 ya venció.',
  offer_fixed: 'Esa oferta tiene un monto fijo. Usa una sin monto.',
  own_domain: 'No puede apuntar a un alias de este mismo dominio.',
  passkey_failed: 'No se pudo comprobar la passkey.',
  passkey_in_use: 'Esa passkey ya está registrada.',
  rate_limited: 'Demasiados intentos. Espera un minuto.',
  shared_alias: 'Otra persona usa este alias.',
  unknown_passkey: 'Esa passkey no pertenece a esta instancia.',
  unsupported_network: 'Esa oferta no es de la red principal de Bitcoin.',
  uri_too_long: 'Esa oferta es demasiado larga para el DNS.',
}
export const message = (code) => ERRORS[code] ?? 'Algo falló. Inténtalo de nuevo.'

export async function request(path, body) {
  let response
  try {
    response = await fetch(path, {
      method: body ? 'POST' : 'GET',
      headers: body && { 'content-type': 'application/json' },
      body: body && JSON.stringify(body),
    })
  } catch {
    throw Object.assign(new Error('offline'), { code: 'offline' })
  }
  const data = await response.json().catch(() => ({}))
  if (!response.ok) throw Object.assign(new Error(data.error), { code: data.error })
  return data
}

async function copy(text) {
  if (navigator.clipboard) return navigator.clipboard.writeText(text)
  // Pages opened by IP address, without https, have no clipboard API.
  const field = el('textarea', { value: text })
  document.body.append(field)
  field.select()
  const done = document.execCommand('copy')
  field.remove()
  if (!done) throw new Error('copy')
}

export const copyButton = (text, label = 'Copiar') =>
  el('button', {
    type: 'button',
    onclick: async ({ currentTarget: button }) => {
      const done = await copy(text).then(
        () => true,
        () => false,
      )
      button.textContent = done ? 'Copiado' : 'No se pudo copiar'
      setTimeout(() => (button.textContent = label), 1500)
    },
  }, label)
