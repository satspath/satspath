import { copyButton, el, message, request } from './ui.js'

const app = document.getElementById('app')
const { startAuthentication, startRegistration } = window.SimpleWebAuthnBrowser
let me

const show = (...nodes) => app.replaceChildren(...nodes.filter(Boolean))

async function usePasskey() {
  const { flow, options } = await request('/api/login/start', {})
  const response = await startAuthentication({ optionsJSON: options })
  await request('/api/login/finish', { flow, response })
}
/** Asks for the passkey only when the server wants a recent confirmation, then repeats the change. */
async function change(path, body = {}) {
  try {
    return await request(path, body)
  } catch (error) {
    if (error.code !== 'confirm') throw error
    await usePasskey()
    return request(path, body)
  }
}

const explain = (error) =>
  error.name === 'NotAllowedError' || error.name === 'AbortError' ? 'El navegador no completó la passkey. Inténtalo otra vez y confirma el aviso de tu dispositivo. Si no aparece, abre este enlace en Chrome o Edge.' : message(error.code)

/** A form that disables its button while it works and says what went wrong. */
function form(fields, label, submit, extra = []) {
  const status = el('p', { role: 'alert', class: 'bad', hidden: true })
  const button = el('button', { class: 'main', type: 'submit' }, label)
  return el(
    'form',
    {
      onsubmit: async (event) => {
        event.preventDefault()
        status.hidden = true
        button.disabled = true
        try {
          await submit(new FormData(event.target))
        } catch (error) {
          status.textContent = explain(error)
          status.hidden = false
        } finally {
          button.disabled = false
        }
      },
    },
    fields,
    status,
    el('div', { class: 'row' }, button, extra),
  )
}
const action = (label, run) =>
  el('button', {
    type: 'button',
    onclick: async ({ currentTarget: button }) => {
      button.disabled = true
      try {
        await run()
      } catch (error) {
        alert(explain(error))
      } finally {
        button.disabled = false
      }
    },
  }, label)

const nameField = () =>
  el('label', {}, 'Tu alias',
    el('div', { class: 'suffix' },
      el('input', { name: 'name', required: true, maxLength: 63, autocapitalize: 'none', autocomplete: 'off', spellcheck: false, placeholder: 'jorge' }),
      el('span', {}, '@' + me.domain)))

// ---------------------------------------------------------------------------
// Claim and sign in

async function claimScreen(token) {
  let link
  try {
    link = await request('/api/link', { token })
  } catch (error) {
    return show(el('h1', {}, 'Enlace no válido'), el('p', {}, explain(error)), action('Entrar', () => {
      // Otherwise the panel would open this link again after signing in.
      history.replaceState(null, '', '/')
      loginScreen()
    }))
  }
  const title = link.recovery ? 'Recuperar el acceso' : link.address ? link.address : 'Reclama tu alias'
  const text = link.recovery
    ? 'Crea una passkey nueva. Las anteriores dejarán de funcionar.'
    : link.address
      ? 'Te compartieron este alias. Crea una passkey para controlarlo y decidir dónde recibes.'
      : 'Será tu nombre para recibir Bitcoin. Lo controlas con una passkey, sin contraseña.'
  show(
    el('h1', {}, title),
    el('p', { class: 'muted' }, text),
    el('section', {},
      form(!link.recovery && !link.address ? [nameField()] : [], 'Crear passkey', async (data) => {
        const { flow, options } = await request('/api/claim/start', { token, name: data.get('name') })
        const response = await startRegistration({ optionsJSON: options })
        await request('/api/claim/finish', { flow, response })
        history.replaceState(null, '', '/')
        await start()
      })),
    link.address && el('p', { class: 'small muted' }, `Quien administra ${me.domain} puede retirarte este alias.`),
  )
}

function loginScreen() {
  show(
    el('h1', {}, me.domain),
    me.ready
      ? el('section', {}, form([el('p', {}, 'Entra con tu passkey para manejar tus alias.')], 'Entrar', async () => {
          await usePasskey()
          await start()
        }))
      : el('p', {}, 'Esta instancia aún no tiene dueño. Abre el enlace que aparece en la consola del servidor.'),
  )
}

// ---------------------------------------------------------------------------
// Panel

const CHECKS = {
  ok: ['good', 'Funciona'],
  off: ['muted', 'Sin usar'],
  local: ['muted', 'Solo en tu red. Publica la instancia para recibir desde internet.'],
  web_other: ['bad', 'Tu dominio responde, pero no desde esta instancia.'],
  web_unreachable: ['bad', 'Tu dominio no responde desde internet en /.well-known/lnurlp/.'],
  dns_missing: ['bad', 'El registro aún no aparece. Puede tardar unos minutos.'],
  dns_other: ['bad', 'El DNS todavía tiene otro valor.'],
  dns_leftover: ['bad', 'Queda un registro antiguo que debes borrar.'],
  dnssec_missing: ['bad', 'Activa DNSSEC en tu dominio. Sin él, las wallets rechazan el registro.'],
  dns_unchecked: ['muted', 'Sin comprobar'],
}
const checkLine = (label, code) => {
  const [style, text] = CHECKS[code] ?? ['bad', message(code)]
  return el('li', {}, `${label}: `, el('span', { class: style }, text))
}

function dnsNote(alias) {
  const { state, record, value } = alias.dns
  if (state === 'published') return el('p', { class: 'small good' }, 'Registro DNS guardado.')
  if (state === 'busy')
    return el('p', { class: 'bad' }, `Ya hay otro registro de pago en ${record}. Bórralo y vuelve a guardar.`)
  if (state === 'error')
    return el('div', {},
      el('p', { class: 'bad' }, 'El DNS no se actualizó. Puede seguir mostrando el destino anterior.'),
      action('Reintentar', async () => {
        await request(`/api/aliases/${alias.name}/sync`, {})
        await panel()
      }))
  if (state === 'manual')
    return el('div', {},
      el('p', {}, 'Crea este registro TXT en el DNS de tu dominio, o conecta Cloudflare para que se haga solo:'),
      el('code', {}, record), copyButton(record, 'Copiar nombre'),
      el('code', {}, value), copyButton(value, 'Copiar valor'))
  if (state === 'remove')
    return el('div', {}, el('p', { class: 'bad' }, 'Borra este registro TXT de tu DNS. Después pulsa «Comprobar».'), el('code', {}, record))
  return null
}

function editForm(alias) {
  const kind = el('select', { name: 'kind' },
    el('option', { value: 'store', disabled: !me.lnbits }, me.lnbits ? 'LNbits de la tienda' : 'LNbits (sin conectar)'),
    el('option', { value: 'address' }, 'Una Lightning Address que ya tengo'),
    el('option', { value: 'none' }, 'Sin Lightning'))
  kind.value = alias.lightning.kind
  const address = el('label', {}, 'Lightning Address',
    el('input', { name: 'address', value: alias.lightning.address ?? '', autocapitalize: 'none', spellcheck: false, placeholder: 'nombre@proveedor.com' }))
  const onchain = el('input', { name: 'onchain', value: alias.onchain ?? '', autocapitalize: 'none', autocomplete: 'off', spellcheck: false, placeholder: 'bc1…' })
  const offer = el('textarea', { name: 'offer', rows: 2, value: alias.offer ?? '', autocapitalize: 'none', spellcheck: false, placeholder: 'lno1…' })
  const publish = el('input', { type: 'checkbox', name: 'publish', checked: alias.publishOnchain })
  const phoenix = el('div', {},
    el('p', { class: 'small' }, 'Tu dirección Bitcoin ya sale en tu página de pago. Para que Sparrow la encuentre por el nombre hay que publicarla en el DNS, pero sin una oferta BOLT12 Phoenix dejaría de poder pagar este alias.'),
    el('label', { class: 'check' }, publish, 'Publicarla igualmente'))
  const refresh = () => {
    address.hidden = kind.value !== 'address'
    phoenix.hidden = me.local || !(onchain.value.trim() && !offer.value.trim() && kind.value !== 'none')
  }
  for (const input of [kind, onchain, offer]) input.addEventListener('input', refresh)
  refresh()

  return form(
    [
      el('label', {}, 'Recibir por Lightning', kind),
      address,
      el('label', {}, 'Dirección Bitcoin (on-chain)', onchain),
      el('label', {}, 'Oferta BOLT12 (opcional)', offer),
      phoenix,
      el('label', { class: 'check' }, el('input', { type: 'checkbox', name: 'enabled', checked: alias.enabled }), 'Alias activo'),
    ],
    'Guardar',
    async (data) => {
      await change(`/api/aliases/${alias.name}`, {
        lightning: { kind: data.get('kind'), ...(data.get('kind') === 'address' && { address: data.get('address') }) },
        onchain: data.get('onchain'),
        offer: data.get('offer'),
        publishOnchain: data.get('publish') === 'on',
        enabled: data.get('enabled') === 'on',
      })
      await panel()
    },
  )
}

function aliasCard(alias) {
  const admin = me.user.role === 'admin'
  const mine = !(admin && alias.shared)
  const rails = [
    { store: 'Lightning con LNbits', address: `Lightning con ${alias.lightning.address}` }[alias.lightning.kind],
    alias.onchain && 'Bitcoin on-chain',
    alias.offer && 'BOLT12',
  ].filter(Boolean)
  const checks = el('ul', { hidden: true })
  const share = el('div', {})
  return el('section', {},
    el('div', { class: 'row between' }, el('h2', {}, alias.address), copyButton(alias.address)),
    el('p', { class: alias.enabled && rails.length ? 'muted' : 'bad' },
      !alias.enabled ? 'Desactivado' : rails.length ? 'Recibe por ' + rails.join(', ') : 'Todavía no puede recibir. Elige un destino.'),
    !mine && el('p', { class: 'small muted' }, 'Lo controla la persona con quien lo compartiste.'),
    mine && alias.invited && el('p', { class: 'small muted' }, 'Tiene una invitación pendiente.'),
    dnsNote(alias),
    checks,
    el('div', { class: 'row' },
      el('a', { href: alias.payUrl, target: '_blank', rel: 'noopener' }, 'Página de pago'),
      action('Comprobar', async () => {
        const result = await request(`/api/aliases/${alias.name}/check`, {})
        checks.replaceChildren(checkLine('Wallet Lightning', result.lightning), checkLine('Tu dominio', result.web), checkLine('DNS', result.dns))
        checks.hidden = false
      }),
      admin && mine && action('Compartir', async () => {
        const { url } = await change(`/api/aliases/${alias.name}/share`)
        share.replaceChildren(
          el('p', {}, `Envía este enlace a una sola persona. Quien lo abra controlará ${alias.address}. Vale 7 días y se usa una vez.`),
          me.local && el('p', { class: 'bad' }, 'Mientras la instancia sea local, el enlace solo abre en esta computadora.'),
          el('code', {}, url), copyButton(url, 'Copiar enlace'))
      }),
      admin && (alias.shared || alias.invited) && action(alias.shared ? 'Recuperar alias' : 'Anular invitación', async () => {
        if (alias.shared && !confirm(`¿Recuperar ${alias.address}? La otra persona dejará de recibir aquí.`)) return
        await change(`/api/aliases/${alias.name}/take-back`)
        await panel()
      }),
      admin && mine && action('Eliminar', async () => {
        if (!confirm(`¿Eliminar ${alias.address}? Dejará de recibir pagos.`)) return
        const { record } = await change(`/api/aliases/${alias.name}/delete`)
        if (record) alert(`Borra también el registro TXT ${record} de tu DNS.`)
        await panel()
      })),
    share,
    mine && el('details', { open: !rails.length }, el('summary', {}, 'Editar destinos'), editForm(alias)))
}

const lnbitsCard = () =>
  el('details', { class: 'card', open: !me.lnbits },
    el('summary', {}, me.lnbits ? `LNbits conectado: ${me.lnbitsWallet}` : 'Conectar LNbits'),
    el('p', { class: 'small muted' }, 'Los pagos van directo a tu LNbits. Usa la «Invoice/read key»: crea facturas, pero no puede gastar.'),
    form([
      el('label', {}, 'Dirección de LNbits', el('input', { name: 'url', required: true, value: me.lnbitsUrl ?? '', spellcheck: false, autocapitalize: 'none', placeholder: 'https://lnbits.ejemplo.com' })),
      el('label', {}, 'Invoice/read key', el('input', { name: 'key', type: 'password', required: true, autocomplete: 'off' })),
    ], me.lnbits ? 'Cambiar' : 'Conectar', async (data) => {
      await change('/api/lnbits', { url: data.get('url'), key: data.get('key') })
      await start()
    }, [me.lnbits && action('Desconectar', async () => {
      if (!confirm('Los alias que usan LNbits dejarán de recibir por Lightning. ¿Desconectar?')) return
      await change('/api/lnbits/remove')
      await start()
    })]))

const dnsCard = () =>
  el('details', { class: 'card' },
    el('summary', {}, me.dns ? `DNS conectado: ${me.zone ?? me.domain}` : 'Conectar el DNS (opcional)'),
    el('p', { class: 'small muted' }, 'Si tu dominio está en Cloudflare, los registros se crean solos. Crea un token limitado a tu dominio, con Zone:Read y DNS:Edit. Si usas otro proveedor, verás el registro para copiarlo.'),
    form([el('label', {}, 'Token de Cloudflare', el('input', { name: 'token', type: 'password', required: true, autocomplete: 'off' }))],
      me.dns ? 'Cambiar' : 'Conectar', async (data) => {
        await change('/api/dns', { token: data.get('token') })
        await start()
      }, [me.dns && action('Desconectar', async () => {
        if (!confirm('Los registros actuales se quedan en tu DNS y tendrás que cambiarlos a mano. ¿Desconectar?')) return
        await change('/api/dns/remove')
        await start()
      })]))

async function panel() {
  const { aliases } = await request('/api/aliases')
  const admin = me.user.role === 'admin'
  show(
    el('header', {}, el('h1', {}, admin ? me.domain : 'Tu alias'), action('Salir', async () => {
      await request('/api/logout', {})
      await start()
    })),
    admin && me.local && el('section', {},
      el('h2', {}, 'Tu instancia es local'),
      el('p', {}, 'Cualquiera en tu misma red puede abrir tu página de pago y pagarte. Para que el alias funcione en cualquier wallet, publícala en tu dominio: tus alias se conservan.')),
    admin && lnbitsCard(),
    ...aliases.map(aliasCard),
    admin && el('details', { class: 'card' }, el('summary', {}, 'Nuevo alias'),
      form([nameField()], 'Crear alias', async (data) => {
        await request('/api/aliases', { name: data.get('name') })
        await panel()
      })),
    admin && !me.local && dnsCard(),
    el('details', { class: 'card' }, el('summary', {}, 'Passkeys'),
      el('p', { class: 'small muted' }, admin
        ? 'Añade otra en un segundo dispositivo. Si pierdes todas, solo podrás recuperar el acceso desde el servidor.'
        : 'Añade otra en un segundo dispositivo. Si pierdes todas, pide que te compartan el alias de nuevo.'),
      action('Añadir passkey', async () => {
        const { flow, options } = await change('/api/passkeys/start')
        const response = await startRegistration({ optionsJSON: options })
        await request('/api/passkeys/finish', { flow, response })
        alert('Passkey añadida.')
      })),
  )
}

async function start() {
  me = await request('/api/me')
  // Passkeys do not work when the panel is opened by IP address.
  if (location.origin !== me.panel)
    return show(el('h1', {}, 'SatsPath'), el('p', {}, `El panel solo se abre en ${me.panel}, desde la computadora donde está instalado.`))
  const token = me.claim ?? new URLSearchParams(location.hash.slice(1)).get('claim')
  if (token) return claimScreen(token)
  return me.user ? panel() : loginScreen()
}
window.addEventListener('hashchange', () => void start())
start().catch((error) => show(el('p', { class: 'bad' }, explain(error))))
