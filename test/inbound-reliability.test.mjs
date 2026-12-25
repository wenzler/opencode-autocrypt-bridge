import test from 'node:test'
import assert from 'node:assert/strict'
import * as openpgp from 'openpgp'
import { createBridge, responsePreview } from '../src/bridge.js'
import { loadConfig } from '../src/config.js'
import { keyFingerprint } from '../src/crypto.js'
import { armorToBase64, autocryptHeader } from '../src/headers.js'
import { rescanMailbox, startImap } from '../src/mail.js'

async function keyPair(email) {
  const pair = await openpgp.generateKey({
    type: 'ecc',
    curve: 'curve25519',
    userIDs: [{ name: email.split('@')[0], email }],
    format: 'object',
  })
  return {
    privateKey: pair.privateKey,
    publicB64: armorToBase64(pair.publicKey.armor()),
  }
}

function mailConfig(overrides = {}) {
  return loadConfig({
    address: 'bot@example.org',
    displayName: 'Bridge',
    imapHost: 'imap.example.org',
    imapPassword: 'test',
    smtpHost: 'smtp.example.org',
    smtpPassword: 'test',
    pinnedContact: 'contact@example.net',
    pinnedFingerprint: '669AE77C1D829C65258FC4F8F220CFCAEAA9A4CE',
    ...overrides,
  }, {})
}

function fakeImapClient({ deleted = [], uid = 7 } = {}) {
  return {
    usable: true,
    idling: false,
    mailbox: null,
    capabilities: { has: () => true },
    on() {},
    async connect() {},
    async mailboxOpen() {
      this.mailbox = { uidValidity: 42, uidNext: 20, exists: 1 }
    },
    async *fetch() {
      yield { uid, size: 128 }
    },
    async fetchOne() {
      return { source: Buffer.from('message source') }
    },
    async noop() {},
    async idle() {},
    async messageDelete(uid) {
      deleted.push(uid)
    },
    async close() {},
  }
}

test('a failed rescan keeps the checkpoint behind the message and leaves it in the mailbox', async () => {
  const cfg = mailConfig()
  cfg.imap.deleteAfterRead = true
  const store = new Map()
  const deleted = []
  const attempts = []
  const client = fakeImapClient({ deleted })
  const result = await rescanMailbox(cfg, store, async () => {
    attempts.push(1)
    return false
  }, () => {}, undefined, () => client)
  assert.equal(result.processed, 0)
  assert.equal(attempts.length, 1)
  assert.equal(store.has('imap:INBOX'), false)
  assert.deepEqual(deleted, [])
})

test('a successful rescan advances the checkpoint and expunges when configured', async () => {
  const cfg = mailConfig()
  cfg.imap.deleteAfterRead = true
  const store = new Map()
  const deleted = []
  const client = fakeImapClient({ deleted })
  const result = await rescanMailbox(cfg, store, async () => true, () => {}, undefined, () => client)
  assert.equal(result.processed, 1)
  assert.deepEqual(store.get('imap:INBOX'), { validity: '42', uid: 7 })
  assert.deepEqual(deleted, [7])
})

test('the live IMAP loop retries a failed message instead of deleting it', async () => {
  const cfg = mailConfig()
  cfg.imap.deleteAfterRead = true
  cfg.imap.pollIntervalMs = 1
  const store = new Map()
  const deleted = []
  const controller = new AbortController()
  let calls = 0
  const client = fakeImapClient({ deleted, uid: 25 })
  await startImap(cfg, store, async () => {
    calls += 1
    controller.abort()
    return false
  }, controller.signal, () => {}, () => client)
  assert.equal(calls, 1)
  assert.deepEqual(store.get('imap:INBOX'), { validity: '42', uid: 19 })
  assert.deepEqual(deleted, [])
})

function scriptedImapClient({ idle = true, onIdle = () => {}, uids = [20, 21] } = {}) {
  const handlers = new Map()
  let fetches = 0
  const client = {
    usable: true,
    idling: false,
    mailbox: null,
    noopCalls: 0,
    capabilities: { has: (name) => (name === 'IDLE' ? idle : false) },
    on(event, callback) { handlers.set(event, callback) },
    emit(event, payload) { handlers.get(event)?.(payload) },
    async connect() {},
    async mailboxOpen() {
      this.mailbox = { uidValidity: 42, uidNext: 20, exists: 1 }
    },
    async *fetch() {
      const uid = uids[fetches++]
      if (uid) yield { uid, size: 128 }
    },
    async fetchOne(uid) {
      return { source: Buffer.from(`source ${uid}`) }
    },
    async noop() { this.noopCalls += 1 },
    async idle() { await onIdle(client) },
    async messageDelete() {},
    async close() {},
  }
  return client
}

test('live IMAP diagnostics label only IDLE push and interval poll fetches', async () => {
  async function run({ idle, idlePush, result = true }) {
    const cfg = mailConfig()
    cfg.imap.pollIntervalMs = idle ? 10_000 : 1
    const store = new Map()
    const controller = new AbortController()
    const diagnostics = []
    const messages = []
    let pushed = false
    const client = scriptedImapClient({
      idle,
      uids: [20, 21],
      onIdle: (current) => {
        if (!idlePush || pushed) return
        pushed = true
        current.idling = true
        current.emit('exists', { path: 'INBOX', count: 2 })
        current.idling = false
      },
    })
    await startImap(cfg, store, async (source) => {
      messages.push(source.toString())
      if (messages.length === 2) controller.abort()
      return result
    }, controller.signal, () => {}, () => client, (event) => diagnostics.push(event))
    return { diagnostics, messages }
  }

  const push = await run({ idle: true, idlePush: true })
  assert.deepEqual(push.messages, ['source 20', 'source 21'])
  assert.deepEqual(push.diagnostics, [{ source: 'push', uid: 21, result: true }])

  const poll = await run({ idle: true, idlePush: false, result: 'skip' })
  assert.deepEqual(poll.messages, ['source 20', 'source 21'])
  assert.deepEqual(poll.diagnostics, [{ source: 'poll', uid: 21, result: 'skip' }])

  const fallback = await run({ idle: false, result: false })
  assert.deepEqual(fallback.messages, ['source 20', 'source 21'])
  assert.deepEqual(fallback.diagnostics, [{ source: 'poll', uid: 21, result: false }])

  assert.equal(responsePreview('  one\n two\tthree  ', 64), 'one two three')
  assert.equal(responsePreview('x'.repeat(100)), `${'x'.repeat(63)}…`)
  assert.equal(responsePreview('x'.repeat(64)).length, 64)
})

test('bridge status persists push/poll diagnostics, per-message summaries and response previews', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net')
  const fingerprint = await keyFingerprint(contact.publicB64)
  const cfg = mailConfig({
    remoteMode: 'autocrypt',
    generateKey: false,
    pinnedFingerprint: fingerprint,
  })
  const values = new Map()
  values.set('autocrypt.state', {
    sessions: { 'contact@example.net': 'session-1' },
    peers: { 'contact@example.net': { keydata: contact.publicB64 } },
    seen: [],
    threads: {},
    sessionContacts: { 'session-1': 'contact@example.net' },
    meta: {},
    handshake: { phase: 'established', established: true, verified: false, lastError: '' },
    watches: {},
    pending: {},
    questions: {},
    sent: {},
    outbox: [],
  })
  const session = {
    id: 'session-1',
    title: 'Diagnostic session',
    projectID: 'project-1',
    location: { directory: '/tmp' },
    time: { updated: 10 },
  }
  const ctx = {
    storage: {
      async get(key) { return values.get(key) },
      async set(key, value) { values.set(key, value) },
    },
    session: {
      async get({ sessionID }) {
        if (sessionID !== session.id) throw new Error(`Unknown session ${sessionID}`)
        return session
      },
      async list() { return { data: [session] } },
      async create() { return session },
      async prompt() { return { id: 'user-message' } },
      async wait() {},
      async context() { return [] },
    },
    event: { subscribe() { return (async function* () {})() } },
    location: { directory: '/tmp' },
  }
  const sent = []
  let diagnostic
  const bridge = await createBridge(ctx, cfg, {
    identity: bot,
    sender: { async send(raw, to) { sent.push({ raw: raw.toString('utf8'), to }) } },
    log: () => {},
    startImap: async (...args) => { diagnostic = args[6] },
  })
  assert.equal(await bridge.start(), true)
  const rawMail = (from, subject, text, messageId) => Buffer.from([
    `From: ${from}`,
    'To: <bot@example.org>',
    `Subject: ${subject}`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: <${messageId}>`,
    ...(from.includes('contact@example.net')
      ? [`Autocrypt: ${autocryptHeader('contact@example.net', contact.publicB64, true)}`]
      : []),
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: 7bit',
    '',
    text,
    '',
  ].join('\r\n'))

  assert.equal(await bridge.process(rawMail('Contact <contact@example.net>', 'Diagnostic status', '!status', 'diag-1@example.net')), true)
  let status = await bridge.getStatus()
  assert.ok(status.lastResponsePreview.startsWith('Email-bound session: session-1 Title: Diagnostic session'))
  assert.ok(status.lastResponsePreview.length <= 64)
  assert.ok(status.lastResponsePreview.endsWith('…'))
  assert.equal(status.lastPushMessage, '')
  assert.equal(status.lastManualFetchMessage, '')

  diagnostic({ source: 'push', uid: 41, result: true })
  status = await bridge.getStatus()
  assert.match(status.lastPushMessage, /^UID 41 · handled · contact@example\.net · Diagnostic status · \d{4}-\d{2}-\d{2}T/)
  assert.equal(status.lastManualFetchMessage, '')

  const previewBefore = status.lastResponsePreview
  assert.equal(await bridge.process(rawMail('Stranger <stranger@example.net>', 'Spam', 'ignored', 'diag-2@example.net')), true)
  assert.equal((await bridge.getStatus()).lastResponsePreview, previewBefore, 'ignored mail does not fake a response')
  diagnostic({ source: 'poll', uid: 42, result: 'skip' })
  status = await bridge.getStatus()
  assert.match(status.lastManualFetchMessage, /^UID 42 · quarantined · stranger@example\.net · Spam · /)
  assert.match(status.lastPushMessage, /^UID 41 · handled · contact@example\.net · Diagnostic status · /)

  const rawNoFrom = Buffer.from('Subject: Broken header\r\n\r\n!status\r\n')
  assert.equal(await bridge.process(rawNoFrom), true)
  diagnostic({ source: 'push', uid: 43, result: true })
  status = await bridge.getStatus()
  assert.match(status.lastPushMessage, /^UID 43 · handled · unknown · Broken header · /)
  assert.equal(await bridge.process(rawMail('Contact <contact@example.net>', 'Retry diagnostic', '!status', 'diag-3@example.net')), true)
  diagnostic({ source: 'poll', uid: 44, result: false })
  status = await bridge.getStatus()
  assert.match(status.lastManualFetchMessage, /^UID 44 · retry · contact@example\.net · Retry diagnostic · /)

  await new Promise((resolve) => setImmediate(resolve))
  const persisted = values.get('autocrypt.state').meta
  assert.match(persisted.lastPushMessage, /^UID 43 · handled · unknown · Broken header · /)
  assert.match(persisted.lastManualFetchMessage, /^UID 44 · retry · contact@example\.net · Retry diagnostic · /)
  assert.equal(persisted.lastResponsePreview, status.lastResponsePreview)
  await bridge.stop()
})

test('a quarantined rescan advances the checkpoint but keeps the mail', async () => {
  const cfg = mailConfig()
  cfg.imap.deleteAfterRead = true
  const store = new Map()
  const deleted = []
  const client = fakeImapClient({ deleted })
  const result = await rescanMailbox(cfg, store, async () => 'skip', () => {}, undefined, () => client)
  assert.equal(result.processed, 0)
  assert.deepEqual(store.get('imap:INBOX'), { validity: '42', uid: 7 })
  assert.deepEqual(deleted, [])
})

async function waitFor(promise, ms = 2000) {
  let timer
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('timeout')), ms) }),
    ])
  } finally {
    clearTimeout(timer)
  }
}

test('start and stop emit resolved status objects, not promises', async () => {
  const identity = await keyPair('bot@example.org')
  const cfg = mailConfig()
  cfg.generateKey = false
  const values = new Map()
  const ctx = {
    storage: {
      async get(key) { return values.get(key) },
      async set(key, value) { values.set(key, value) },
    },
    session: {},
    event: { subscribe() { return (async function* () {})() } },
    location: { directory: '/tmp' },
  }
  let resolveStarted
  let resolveStopped
  const started = new Promise((resolve) => { resolveStarted = resolve })
  const stopped = new Promise((resolve) => { resolveStopped = resolve })
  const statuses = []
  const bridge = await createBridge(ctx, cfg, {
    identity,
    log: () => {},
    sender: { async send() {} },
    startImap: async () => {},
    onStatus(status) {
      statuses.push(status)
      if (status?.running === true) resolveStarted(status)
      if (statuses.length > 1 && status?.running === false) resolveStopped(status)
    },
  })
  bridge.start()
  const startStatus = await waitFor(started)
  assert.equal(typeof startStatus.then, 'undefined')
  assert.equal(startStatus.running, true)
  bridge.stop()
  const stopStatus = await waitFor(stopped)
  assert.equal(typeof stopStatus.then, 'undefined')
  assert.equal(stopStatus.running, false)
})

test('a malformed message is consumed instead of blocking the mailbox', async () => {
  const identity = await keyPair('bot@example.org')
  const cfg = mailConfig({ generateKey: false })
  const values = new Map()
  const ctx = {
    storage: {
      async get(key) { return values.get(key) },
      async set(key, value) { values.set(key, value) },
    },
    session: {},
    event: { subscribe() { return (async function* () {})() } },
    location: { directory: '/tmp' },
  }
  const bridge = await createBridge(ctx, cfg, {
    identity,
    log: () => {},
    sender: { async send() {} },
    startImap: async () => {},
  })
  assert.equal(await bridge.process(Buffer.from('not a mail at all')), true)
})

test('repeated inbound failures are bounded and quarantined', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net')
  const cfg = mailConfig({
    remoteMode: 'autocrypt',
    generateKey: false,
    pinnedContactKey: contact.publicB64,
  })
  cfg.pinned.fingerprint = await keyFingerprint(contact.publicB64)
  const values = new Map()
  const ctx = {
    storage: {
      async get(key) { return values.get(key) },
      async set(key, value) { values.set(key, value) },
    },
    session: {
      async get({ sessionID }) { return { id: sessionID, title: 'Quarantine test' } },
      async create() { return { id: 'session-1' } },
      async list() { return { data: [] } },
    },
    event: { subscribe() { return (async function* () {})() } },
    location: { directory: '/tmp' },
  }
  const sent = []
  const bridge = await createBridge(ctx, cfg, {
    identity: bot,
    log: () => {},
    sender: { async send(raw, to) { sent.push({ raw, to }) } },
    encryptMime: async () => { throw new Error('broken encryption key') },
  })
  const raw = Buffer.from([
    'From: Contact <contact@example.net>',
    'To: <bot@example.org>',
    'Subject: Retry test',
    `Date: ${new Date().toUTCString()}`,
    'Message-ID: <quarantine-test@example.net>',
    `Autocrypt: ${autocryptHeader('contact@example.net', contact.publicB64, true)}`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: 7bit',
    '',
    '!sessions',
    '',
  ].join('\r\n'))

  const id = '<quarantine-test@example.net>'
  assert.equal(await bridge.process(raw), false)
  values.get('autocrypt.state').retries[id].nextAt = 0
  assert.equal(await bridge.process(raw), false)
  values.get('autocrypt.state').retries[id].nextAt = 0
  assert.equal(await bridge.process(raw), 'skip')
  const status = await bridge.getStatus()
  assert.equal(status.quarantinedInbound, 1)
  assert.match(status.lastInboundWarning, /Quarantined message/)
  assert.deepEqual(sent, [])
})

test('an encryption failure never falls back to cleartext', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net')
  const cfg = mailConfig({
    remoteMode: 'autocrypt',
    generateKey: false,
    pinnedContactKey: contact.publicB64,
  })
  cfg.pinned.fingerprint = await keyFingerprint(contact.publicB64)
  const values = new Map()
  const ctx = {
    storage: {
      async get(key) { return values.get(key) },
      async set(key, value) { values.set(key, value) },
    },
    session: {
      async get({ sessionID }) {
        if (sessionID !== 'session-1') throw new Error(`Unknown session ${sessionID}`)
        return { id: sessionID, title: 'Encryption test' }
      },
      async create() { return { id: 'session-1', title: 'Encryption test' } },
      async list() { return { data: [] } },
    },
    event: { subscribe() { return (async function* () {})() } },
    location: { directory: '/tmp' },
  }
  const sent = []
  const logs = []
  const bridge = await createBridge(ctx, cfg, {
    identity: bot,
    log: (message) => logs.push(message),
    sender: { async send(raw, to) { sent.push({ raw, to }) } },
    encryptMime: async () => { throw new Error('broken encryption key') },
  })
  const raw = Buffer.from([
    'From: Contact <contact@example.net>',
    'To: <bot@example.org>',
    'Subject: Encryption failure',
    `Date: ${new Date().toUTCString()}`,
    'Message-ID: <encryption-failure@example.net>',
    `Autocrypt: ${autocryptHeader('contact@example.net', contact.publicB64, true)}`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: 7bit',
    '',
    '!sessions',
    '',
  ].join('\r\n'))
  assert.equal(await bridge.process(raw), false)
  assert.deepEqual(sent, [])
  assert.match(logs.join('\n'), /Could not encrypt.*broken encryption key/)
})
