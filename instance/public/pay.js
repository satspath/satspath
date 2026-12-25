import { copyButton, el, message, request } from './ui.js'

const app = document.getElementById('app')
const name = location.pathname.split('/').at(-1)
const base = `/api/pay/${name}`
const sats = new Intl.NumberFormat('es')

const code = (qr, uri, text, label) => [
  el('p', {}, el('a', { href: uri }, el('img', { class: 'qr', src: qr, alt: label }))),
  el('p', {}, copyButton(text, 'Copiar')),
]

async function requested(info, amount) {
  const pay = await request(`${base}/request`, { sats: amount })
  const status = el('p', { role: 'status', class: 'muted' }, pay.hash ? 'Esperando el pago…' : 'Escanea con tu wallet.')
  let open = true
  app.replaceChildren(
    el('h1', {}, info.address),
    el('p', {}, `${sats.format(amount)} sats`),
    ...code(pay.qr, pay.uri, pay.invoice ?? pay.offer ?? pay.onchain, 'Código QR para pagar'),
    el('p', { class: 'small muted' }, (pay.invoice || pay.offer) && pay.onchain ? 'Sirve para Lightning y para Bitcoin on-chain.' : pay.invoice || pay.offer ? 'Pago por Lightning.' : 'Pago on-chain.'),
    status,
    el('button', { type: 'button', onclick: () => { open = false; home(info) } }, 'Cambiar monto'),
  )
  const until = Date.now() + 10 * 60_000
  while (open && pay.hash) {
    await new Promise((resolve) => setTimeout(resolve, 3000))
    if (!open) return
    const { paid } = await request(`${base}/status/${pay.hash}`).catch(() => ({}))
    // The payer may have left this screen during the request.
    if (!open) return
    if (paid) {
      app.replaceChildren(el('h1', { class: 'good' }, 'Pago recibido'), el('p', {}, `${sats.format(amount)} sats para ${info.address}`))
      return
    }
    // Only a clear answer ends the wait: a payment may have arrived just before.
    if (paid === false && Date.now() > until) {
      status.textContent = 'El código venció. Pide uno nuevo.'
      return
    }
  }
}

function home(info) {
  const error = el('p', { role: 'alert', class: 'bad', hidden: true })
  const button = el('button', { class: 'main', type: 'submit' }, 'Crear código de pago')
  app.replaceChildren(
    el('h1', {}, info.address),
    el('section', {},
      el('form', {
        onsubmit: async (event) => {
          event.preventDefault()
          button.disabled = true
          error.hidden = true
          try {
            await requested(info, Number(new FormData(event.target).get('sats')))
          } catch (problem) {
            error.textContent = message(problem.code)
            error.hidden = false
          }
          button.disabled = false
        },
      },
      el('label', {}, 'Monto en sats', el('input', { name: 'sats', type: 'number', min: 1, step: 1, required: true, inputMode: 'numeric' })),
      error, el('p', {}, button))),
    ...(info.lightning?.qr ? [el('details', { class: 'card' }, el('summary', {}, 'Lightning, sin monto'),
      ...code(info.lightning.qr, info.lightning.uri, info.address, 'Código QR de Lightning'))] : []),
    ...(info.onchain ? [el('details', { class: 'card' }, el('summary', {}, 'Bitcoin on-chain, sin monto'),
      ...code(info.onchain.qr, info.onchain.uri, info.onchain.address, 'Código QR de la dirección Bitcoin'), el('code', {}, info.onchain.address))] : []),
    ...(info.bolt12 ? [el('details', { class: 'card' }, el('summary', {}, 'Lightning BOLT12, sin monto'),
      ...code(info.bolt12.qr, info.bolt12.uri, info.bolt12.offer, 'Código QR de la oferta BOLT12'))] : []),
    ...(info.lightning || info.onchain || info.bolt12 ? [] : [el('p', { class: 'bad' }, 'Este alias todavía no puede recibir pagos.')]),
  )
}

request(base).then(home, (error) => app.replaceChildren(el('p', { class: 'bad' }, message(error.code))))
