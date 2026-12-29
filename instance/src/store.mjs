// SQLite storage. One file holds everything a backup needs. Node is single threaded and every call is
// synchronous, so code without an `await` between a read and a write is atomic.
import { chmodSync, mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'

const SCHEMA = `
  CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL CHECK (role IN ('admin', 'member')), created INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS credentials (
    id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    public_key BLOB NOT NULL, counter INTEGER NOT NULL, transports TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS aliases (
    name TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id),
    lightning TEXT NOT NULL, onchain TEXT, offer TEXT,
    publish_onchain INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1,
    dns TEXT NOT NULL DEFAULT '{"state":"none"}', created INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS links (hash TEXT PRIMARY KEY, alias TEXT REFERENCES aliases(name) ON DELETE CASCADE, expires INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS sessions (
    hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires INTEGER NOT NULL, verified INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS invoices (hash TEXT PRIMARY KEY, alias TEXT NOT NULL, expires INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY, at INTEGER NOT NULL, user_id TEXT, action TEXT NOT NULL, alias TEXT, detail TEXT);
`

export function openStore(dataDir) {
  let db
  if (dataDir === ':memory:') db = new DatabaseSync(':memory:')
  else {
    mkdirSync(dataDir, { recursive: true, mode: 0o700 })
    const file = join(dataDir, 'satspath.db')
    db = new DatabaseSync(file)
    // It holds the LNbits invoice key and the DNS token.
    chmodSync(file, 0o600)
    db.exec('PRAGMA journal_mode = WAL')
  }
  db.exec('PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;' + SCHEMA)

  const get = (sql, ...args) => db.prepare(sql).get(...args)
  const all = (sql, ...args) => db.prepare(sql).all(...args)
  const run = (sql, ...args) => db.prepare(sql).run(...args)
  const alias = (row) =>
    row && {
      ...row,
      lightning: JSON.parse(row.lightning),
      dns: JSON.parse(row.dns),
      publish_onchain: Boolean(row.publish_onchain),
      enabled: Boolean(row.enabled),
    }

  return {
    get,
    all,
    run,
    close: () => db.close(),
    setting: (key) => {
      const row = get('SELECT value FROM settings WHERE key = ?', key)
      return row && JSON.parse(row.value)
    },
    setSetting: (key, value) =>
      value === null
        ? run('DELETE FROM settings WHERE key = ?', key)
        : run('INSERT OR REPLACE INTO settings VALUES (?, ?)', key, JSON.stringify(value)),
    alias: (name) => alias(get('SELECT * FROM aliases WHERE name = ?', name)),
    aliases: (ownerId) =>
      (ownerId
        ? all('SELECT * FROM aliases WHERE owner_id = ? ORDER BY created', ownerId)
        : all('SELECT * FROM aliases ORDER BY created')
      ).map(alias),
    /** Fails if the name is taken. */
    addAlias: (name, ownerId, lightning, now) =>
      run(
        'INSERT INTO aliases (name, owner_id, lightning, created) VALUES (?, ?, ?, ?)',
        name,
        ownerId,
        JSON.stringify(lightning),
        now,
      ),
    saveAlias: (row) =>
      run(
        'UPDATE aliases SET owner_id = ?, lightning = ?, onchain = ?, offer = ?, publish_onchain = ?, enabled = ? WHERE name = ?',
        row.owner_id,
        JSON.stringify(row.lightning),
        row.onchain,
        row.offer,
        Number(row.publish_onchain),
        Number(row.enabled),
        row.name,
      ),
    saveDns: (name, dns) => run('UPDATE aliases SET dns = ? WHERE name = ?', JSON.stringify(dns), name),
    audit: (userId, action, aliasName, detail, now) =>
      run(
        'INSERT INTO audit (at, user_id, action, alias, detail) VALUES (?, ?, ?, ?, ?)',
        now,
        userId,
        action,
        aliasName ?? null,
        detail ? JSON.stringify(detail) : null,
      ),
    prune: (now) => {
      for (const table of ['links', 'sessions', 'invoices']) run(`DELETE FROM ${table} WHERE expires <= ?`, now)
    },
  }
}
