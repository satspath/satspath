// Passkeys, sessions and one-time links. Challenges are used once and live five minutes.
import { createHash, randomBytes, randomUUID } from 'node:crypto'
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server'
import { fail } from './http.mjs'

const MINUTE = 60_000
const FLOW_MS = 5 * MINUTE
const SESSION_MS = 12 * 60 * MINUTE
/** Changing where money goes needs a passkey check this recent. */
export const FRESH_MS = 5 * MINUTE
const MAX_FLOWS = 1000
/** ES256 and RS256. Every platform has one of them; the library also offers newer ones that some reject. */
const ALGORITHMS = [-7, -257]

const token = () => randomBytes(32).toString('base64url')
const hash = (value) => createHash('sha256').update(String(value)).digest('hex')

export function createAuth({ store, origin, rpId, now = Date.now }) {
  const flows = new Map()
  const begin = (flow) => {
    for (const [id, entry] of flows) if (entry.expires <= now()) flows.delete(id)
    if (flows.size >= MAX_FLOWS) fail('rate_limited', 429)
    const id = token()
    flows.set(id, { ...flow, expires: now() + FLOW_MS })
    return id
  }
  const take = (id, kind) => {
    const flow = flows.get(id)
    flows.delete(id)
    if (!flow || flow.kind !== kind || flow.expires <= now()) fail('expired_challenge')
    return flow
  }

  const link = (value) =>
    store.get('SELECT * FROM links WHERE hash = ? AND expires > ?', hash(value), now()) ?? fail('invalid_link', 404)

  /** Without an alias, the link gives control of the whole instance. */
  const createLink = (alias, days = 7) => {
    const value = token()
    // A new invitation replaces the previous one. Setup links last until one is used, so a restart
    // does not break the one the owner already has.
    if (alias) store.run('DELETE FROM links WHERE alias = ?', alias)
    store.run('INSERT INTO links VALUES (?, ?, ?)', hash(value), alias ?? null, now() + days * 24 * 60 * MINUTE)
    return value
  }

  const startSession = (userId) => {
    const value = token()
    store.run('INSERT INTO sessions VALUES (?, ?, ?, ?)', hash(value), userId, now() + SESSION_MS, now())
    return value
  }

  return {
    createLink,
    link,
    startSession,

    session(value) {
      if (!value) return null
      return (
        store.get(
          `SELECT s.hash, s.verified, u.id, u.name, u.role FROM sessions s JOIN users u ON u.id = s.user_id
           WHERE s.hash = ? AND s.expires > ?`,
          hash(value),
          now(),
        ) ?? null
      )
    },
    /** Recovery ends sessions at once, also for requests that were waiting for something. */
    stillOpen(session) {
      if (!store.get('SELECT 1 FROM sessions WHERE hash = ? AND expires > ?', session.hash, now())) fail('login', 401)
    },
    isFresh: (session) => now() - session.verified < FRESH_MS,
    endSession: (session) => store.run('DELETE FROM sessions WHERE hash = ?', session.hash),

    async registerOptions({ kind, link: linkValue, user, label }) {
      const options = await generateRegistrationOptions({
        rpName: 'SatsPath',
        rpID: rpId,
        userName: label,
        userDisplayName: label,
        attestationType: 'none',
        supportedAlgorithmIDs: ALGORITHMS,
        authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
        excludeCredentials: user
          ? store.all('SELECT id FROM credentials WHERE user_id = ?', user.id).map(({ id }) => ({ id }))
          : [],
      })
      return {
        flow: begin({ kind, challenge: options.challenge, link: linkValue, userId: user?.id, label }),
        options,
      }
    },

    /** Checks the new passkey. The caller decides what it is for, then calls `addCredential`. */
    async verifyRegistration(kind, flowId, response) {
      const flow = take(flowId, kind)
      const result = await verifyRegistrationResponse({
        response,
        expectedChallenge: flow.challenge,
        expectedOrigin: origin,
        expectedRPID: rpId,
        requireUserVerification: true,
        supportedAlgorithmIDs: ALGORITHMS,
      }).catch(() => null)
      if (!result?.verified) fail('passkey_failed')
      const { credential } = result.registrationInfo
      if (store.get('SELECT 1 FROM credentials WHERE id = ?', credential.id)) fail('passkey_in_use', 409)
      return { flow, credential }
    },
    addUser(name, role) {
      const id = randomUUID()
      store.run('INSERT INTO users VALUES (?, ?, ?, ?)', id, name, role, now())
      return id
    },
    addCredential: (userId, { id, publicKey, counter, transports = [] }) =>
      store.run(
        'INSERT INTO credentials VALUES (?, ?, ?, ?, ?)',
        id,
        userId,
        publicKey,
        counter,
        JSON.stringify(transports),
      ),
    /** Synchronous, so a link cannot be used twice. */
    useLink(value) {
      const found = link(value)
      store.run('DELETE FROM links WHERE hash = ? OR (alias IS NULL AND ? IS NULL)', found.hash, found.alias)
      return found
    },

    async loginOptions() {
      const options = await generateAuthenticationOptions({ rpID: rpId, userVerification: 'required' })
      return { flow: begin({ kind: 'login', challenge: options.challenge }), options }
    },
    /** With a session, this confirms it is still the same person and refreshes it. */
    async login(flowId, response, session) {
      const flow = take(flowId, 'login')
      const row =
        typeof response?.id === 'string' && store.get('SELECT * FROM credentials WHERE id = ?', response.id)
      if (!row || (session && row.user_id !== session.id)) fail('unknown_passkey', 403)
      const result = await verifyAuthenticationResponse({
        response,
        expectedChallenge: flow.challenge,
        expectedOrigin: origin,
        expectedRPID: rpId,
        requireUserVerification: true,
        credential: {
          id: row.id,
          publicKey: row.public_key,
          counter: row.counter,
          transports: JSON.parse(row.transports),
        },
      }).catch(() => null)
      if (!result?.verified) fail('passkey_failed', 403)
      // Recovery may have removed the passkey while it was being checked. Nothing waits after this.
      if (!store.get('SELECT 1 FROM credentials WHERE id = ?', row.id)) fail('unknown_passkey', 403)
      if (session) this.stillOpen(session)
      store.run('UPDATE credentials SET counter = ? WHERE id = ?', result.authenticationInfo.newCounter, row.id)
      if (!session) return startSession(row.user_id)
      store.run('UPDATE sessions SET verified = ? WHERE hash = ?', now(), session.hash)
      return null
    },
  }
}
