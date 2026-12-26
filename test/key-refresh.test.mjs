import test from 'node:test'
import assert from 'node:assert/strict'
import * as openpgp from 'openpgp'
import { createBridge } from '../src/bridge.js'
import { encryptMime, keyFingerprint, validatePeerKeyUpdate } from '../src/crypto.js'
import { loadConfig } from '../src/config.js'
import { armorToBase64, autocryptHeader } from '../src/headers.js'
import { parseIncoming } from '../src/mail.js'
import { buildInnerMime, buildMail, buildPgpMime } from '../src/mime.js'

async function keyPair(email) {
  const pair = await openpgp.generateKey({
    type: 'ecc',
    curve: 'curve25519',
    userIDs: [{ name: email.split('@')[0], email }],
    format: 'object',
  })
  const publicB64 = armorToBase64(pair.publicKey.armor())
  return {
    privateKey: pair.privateKey,
    publicB64,
    fingerprint: await keyFingerprint(publicB64),
  }
}

async function refreshedKey(contact) {
  const privateKey = await contact.privateKey.addSubkey({
    type: 'ecc',
    curve: 'curve25519',
    date: new Date(Date.now() - 60_000),
  })
  const publicB64 = armorToBase64(privateKey.toPublic().armor())
  return { privateKey, publicB64, fingerprint: await keyFingerprint(publicB64) }
}

async function encryptedContactMail(cfg, bot, contact, {
  subject = 'Key refresh test',
  text = '!status',
  messageId = `<key-refresh-${Date.now()}-${Math.random()}@example.net>`,
  autocryptKey = contact.publicB64,
} = {}) {
  const inner = buildInnerMime({
    text,
    headers: [
      'From: Contact <contact@example.net>',
      'To: <bot@example.org>',
      `Subject: ${subject}`,
      `Date: ${new Date().toUTCString()}`,
      `Message-ID: ${messageId}`,
      'Chat-Version: 1.0',
      `Autocrypt: ${autocryptHeader('contact@example.net', autocryptKey, true)}`,
    ],
    protectedHeaders: true,
  })
  const armored = await encryptMime(inner.entity, contact, [bot.publicB64])
  const pgp = buildPgpMime(armored)
  return buildMail({
    cfg,
    to: 'bot@example.org',
    from: 'Contact <contact@example.net>',
    subject,
    messageId,
    publicB64: '',
    contentType: pgp.contentType,
    body: pgp.body,
  })
}

function harness(contact) {
  const cfg = loadConfig({
    address: 'bot@example.org',
    displayName: 'Bridge',
    imapHost: 'imap.example.org',
    imapPassword: 'test',
    smtpHost: 'smtp.example.org',
    smtpPassword: 'test',
    pinnedContact: 'contact@example.net',
    pinnedFingerprint: contact.fingerprint,
    remoteMode: 'autocrypt',
    generateKey: false,
    debugMode: true,
    attachmentDir: '/tmp/opencode-autocrypt-bridge-key-refresh-test',
  }, {})
  const values = new Map()
  const session = {
    id: 'session-1',
    title: 'Refresh',
    projectID: 'project-1',
    location: { directory: '/tmp' },
    time: { created: 10, updated: 20 },
  }
  const ctx = {
    storage: {
      async get(key) { return values.get(key) },
      async set(key, value) { values.set(key, value) },
    },
    session: {
      async create() { return session },
      async get() { return session },
      async list() { return { data: [session] } },
      async prompt() { return { id: 'user-message-1' } },
      async wait() {},
      async context() { return [] },
    },
    event: { subscribe() { return (async function* () {})() } },
    location: { directory: '/tmp' },
  }
  values.set('autocrypt.state', {
    sessions: { 'contact@example.net': session.id },
    peers: { 'contact@example.net': { keydata: contact.publicB64, preferEncrypt: true, seenAt: 1, autocrypt: true } },
    seen: [],
    threads: {},
    sessionContacts: { [session.id]: 'contact@example.net' },
    meta: {},
    handshake: { established: true, verified: false, phase: 'established', lastError: '' },
    watches: {},
    pending: {},
    questions: {},
    sent: {},
    outbox: [],
    aliases: {},
    nextAlias: 1,
  })
  const sent = []
  const sender = {
    async send(raw, to) { sent.push({ raw: raw.toString('utf8'), to }) },
  }
  return { cfg, ctx, values, sent, sender, session }
}

test('a refreshed same-fingerprint key validates and updates the learned peer key', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net')
  const refreshed = await refreshedKey(contact)
  assert.equal(refreshed.fingerprint, contact.fingerprint)
  assert.notEqual(refreshed.publicB64, contact.publicB64)
  assert.equal(await validatePeerKeyUpdate(refreshed.publicB64, contact.fingerprint), contact.fingerprint)

  const h = harness(contact)
  const bridge = await createBridge(h.ctx, h.cfg, {
    identity: bot,
    sender: h.sender,
    log: () => {},
  })
  const mail = await encryptedContactMail(h.cfg, bot, refreshed, {
    subject: 'Re: continue',
    text: '!status',
  })
  await bridge.process(mail)

  const state = h.values.get('autocrypt.state')
  assert.equal(state.peers['contact@example.net'].keydata, refreshed.publicB64)
  assert.equal((await bridge.getStatus()).learnedFingerprint, contact.fingerprint)
  assert.equal(h.sent.length, 1)
  assert.equal(h.sent[0].to, 'contact@example.net')
  const debug = bridge.getDebugLog()
  assert.ok(debug.entries.some((entry) => entry.event === 'learn-peer' && entry.detail.includes('refreshed=true')))
})

test('a corrupted same-fingerprint key refresh is rejected by signature validation', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net')
  const refreshed = await refreshedKey(contact)
  const binary = Buffer.from(refreshed.publicB64, 'base64')
  binary[binary.length - 8] ^= 0xff
  const corrupted = binary.toString('base64')
  assert.equal(await keyFingerprint(corrupted), contact.fingerprint)
  await assert.rejects(
    validatePeerKeyUpdate(corrupted, contact.fingerprint),
    /signature|key|revoked|expired|invalid/i,
  )

  const cfg = loadConfig({
    address: 'bot@example.org',
    displayName: 'Bridge',
    imapHost: 'imap.example.org',
    imapPassword: 'test',
    smtpHost: 'smtp.example.org',
    smtpPassword: 'test',
    pinnedContact: 'contact@example.net',
    pinnedFingerprint: contact.fingerprint,
    remoteMode: 'autocrypt',
    generateKey: false,
    attachmentDir: '/tmp/opencode-autocrypt-bridge-key-refresh-test',
  }, {})
  const mail = await encryptedContactMail(cfg, bot, refreshed, {
    autocryptKey: corrupted,
  })
  await assert.rejects(
    parseIncoming(mail, cfg, bot, () => {}, cfg.pinned, contact.publicB64),
    /Autocrypt key changed from the already learned pinned contact key/,
  )
})

test('a refreshed key with a different fingerprint is still rejected', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net')
  const other = await keyPair('contact@example.net')
  assert.notEqual(other.fingerprint, contact.fingerprint)
  const cfg = loadConfig({
    address: 'bot@example.org',
    displayName: 'Bridge',
    imapHost: 'imap.example.org',
    imapPassword: 'test',
    smtpHost: 'smtp.example.org',
    smtpPassword: 'test',
    pinnedContact: 'contact@example.net',
    pinnedFingerprint: contact.fingerprint,
    remoteMode: 'autocrypt',
    generateKey: false,
    attachmentDir: '/tmp/opencode-autocrypt-bridge-key-refresh-test',
  }, {})
  const mail = Buffer.from([
    'From: Contact <contact@example.net>',
    'To: <bot@example.org>',
    'Subject: different key',
    'Message-ID: <different-key@example.net>',
    `Autocrypt: ${autocryptHeader('contact@example.net', other.publicB64, true)}`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    '',
    'hello',
    '',
  ].join('\r\n'))
  await assert.rejects(
    parseIncoming(mail, cfg, bot, () => {}, cfg.pinned, contact.publicB64),
    /does not match pinned fingerprint/,
  )
})
