import test from 'node:test'
import assert from 'node:assert/strict'
import * as openpgp from 'openpgp'
import { simpleParser } from 'mailparser'
import { createBridge } from '../src/bridge.js'
import { decryptMessage, keyFingerprint } from '../src/crypto.js'
import { formatPeek } from '../src/commands.js'
import { loadConfig } from '../src/config.js'
import {
  armorToBase64,
  autocryptHeader,
  parseAutocryptHeader,
  parseAutocryptHeaders,
  publicKeyToBase64,
} from '../src/headers.js'
import {
  extractArmored,
  hasHeaderProtection,
  HIDDEN_HEADER_NAMES,
  isHiddenHeader,
  isProtectedHeader,
  mergeProtectedHeaders,
  parseDispositionNotification,
  parseRawHeaders,
} from '../src/mime.js'

async function keyPair(email, options = {}) {
  const pair = await openpgp.generateKey({
    type: 'ecc',
    curve: 'curve25519',
    userIDs: [{ name: email.split('@')[0], email }],
    format: 'object',
    ...options,
  })
  const publicArmored = pair.publicKey.armor()
  const publicB64 = armorToBase64(publicArmored)
  return {
    privateKey: pair.privateKey,
    publicArmored,
    publicB64,
    fingerprint: await keyFingerprint(publicB64),
  }
}

function harness(fingerprint, options = {}, contactKey = '') {
  const cfg = loadConfig({
    address: 'bot@example.org',
    displayName: 'Bridge',
    imapHost: 'imap.example.org',
    imapPassword: 'test',
    smtpHost: 'smtp.example.org',
    smtpPassword: 'test',
    pinnedContact: 'contact@example.net',
    pinnedFingerprint: fingerprint,
    ...(contactKey ? { pinnedContactKey: contactKey } : {}),
    remoteMode: 'autocrypt',
    generateKey: false,
    attachmentDir: `/tmp/opencode-ac-protocol-${process.pid}`,
    ...options,
  }, {})
  cfg.remote.progressIntervalMs = 0
  const values = new Map()
  values.set('autocrypt.state', {
    sessions: { 'contact@example.net': 'session-1' },
    peers: {},
    seen: [],
    threads: {},
    sessionContacts: { 'session-1': 'contact@example.net' },
    meta: { [`welcome:contact@example.net:${fingerprint}`]: Date.now() },
    handshake: { established: true, verified: false, phase: 'established', lastError: '' },
    watches: {},
    pending: {},
    questions: {},
    sent: {},
    outbox: [],
    aliases: {},
    nextAlias: 1,
  })
  const session = {
    id: 'session-1',
    title: 'Protocol test',
    projectID: 'project-1',
    location: { directory: '/work/alpha' },
    time: { created: 10, updated: 20 },
  }
  const prompts = []
  const ctx = {
    storage: {
      async get(key) { return values.get(key) },
      async set(key, value) { values.set(key, value) },
    },
    session: {
      async create() { return session },
      async get() { return session },
      async list() { return { data: [session] } },
      async prompt(input) {
        prompts.push(input)
        return { id: input.id }
      },
      async wait() {},
      async context() { return [] },
    },
    event: { subscribe() { return (async function* () {})() } },
    location: { directory: '/work/alpha' },
  }
  const sent = []
  const sender = {
    async send(raw, to, sendOptions = {}) {
      sent.push({ raw: raw.toString('utf8'), to, options: sendOptions })
    },
  }
  return { cfg, ctx, values, sent, sender, prompts }
}

function contactMail(contact, { text = 'hello', messageId = '<protocol@example.net>', headers = [] } = {}) {
  return Buffer.from([
    'From: Contact <contact@example.net>',
    'To: <bot@example.org>',
    'Subject: Protocol test',
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: ${messageId}`,
    `Autocrypt: ${autocryptHeader('contact@example.net', contact.publicB64, true)}`,
    ...headers,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: 7bit',
    '',
    text,
    '',
  ].join('\r\n'))
}

function keyupdateMail(contactKeyArmored, { messageId = '<keyupdate@example.net>' } = {}) {
  const boundary = 'keyupdate-boundary'
  return Buffer.from([
    'From: Contact <contact@example.net>',
    'To: <bot@example.org>',
    'Subject: Keyupdate',
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: ${messageId}`,
    'MIME-Version: 1.0',
    `Content-Type: multipart/report; report-type=disposition-notification; boundary="${boundary}"`,
    '',
    `--${boundary}`,
    'Content-Type: text/plain; charset=utf-8',
    '',
    'This is a receipt notification.',
    `--${boundary}`,
    'Content-Type: message/disposition-notification',
    '',
    'Disposition: automatic-action/MDN-sent-automatically; processed',
    '',
    `--${boundary}`,
    'Content-Type: application/pgp-keys; name="key.asc"',
    'Content-Disposition: attachment; filename="key.asc"',
    'Content-Transfer-Encoding: 7bit',
    '',
    contactKeyArmored.trim(),
    `--${boundary}--`,
    '',
  ].join('\r\n'))
}

async function decryptSent(entry, bot) {
  const armored = extractArmored(entry.raw)
  assert.ok(armored, 'mail is PGP/MIME encrypted')
  const result = await decryptMessage(armored, bot, bot.publicB64)
  assert.equal(result.signatureVerified, true)
  return result.data
}

test('header protection sets and merge rules follow Delta Chat §5.1/§5.2', () => {
  for (const name of ['Return-Path', 'Auto-Submitted', 'Date', 'From', 'To', 'Cc', 'Bcc', 'Message-ID', 'In-Reply-To', 'References', 'Secure-Join', 'Chat-Version', 'Chat-Delete']) {
    assert.equal(isProtectedHeader(name), true, `${name} is protected`)
  }
  assert.equal(isProtectedHeader('X-Custom'), false)
  for (const name of HIDDEN_HEADER_NAMES) assert.equal(isHiddenHeader(name.toUpperCase()), true)
  assert.equal(hasHeaderProtection(new Map([['content-type', 'text/plain; charset=utf-8; hp="cipher"']])), true)
  assert.equal(hasHeaderProtection(new Map([['content-type', 'text/plain; charset=utf-8']])), false)

  const outer = new Map([
    ['from', 'Old <old@example.net>'],
    ['to', '<old@example.net>'],
    ['cc', '<cc@example.net>'],
    ['date', 'Sat, 26 Dec 2026 12:00:00 +0000'],
    ['subject', 'Outer subject'],
    ['list-id', 'outer-list'],
    ['chat-delete', '<outer-delete@example.net>'],
    ['chat-edit', '<outer-edit@example.net>'],
    ['x-custom', 'outer'],
  ])
  const inner = new Map([
    ['from', 'Alice <alice@example.org>'],
    ['to', ''],
    ['subject', 'Inner subject'],
    ['date', ''],
    ['message-id', '<inner@example.org>'],
    ['chat-delete', '<inner-delete@example.net>'],
    ['x-custom', ''],
    ['content-type', 'text/plain; charset=utf-8; protected-headers="v1"; hp="cipher"'],
  ])
  const merged = mergeProtectedHeaders(outer, inner, { encrypted: true })
  assert.equal(merged.get('from'), 'Alice <alice@example.org>')
  assert.equal(merged.has('to'), false, 'empty protected identity clears outer value')
  assert.equal(merged.has('cc'), false, 'hp replaces recipient identities wholesale')
  assert.equal(merged.has('date'), false, 'empty hp header clears outer Date')
  assert.equal(merged.get('subject'), 'Inner subject')
  assert.equal(merged.has('list-id'), false, 'encrypted signed mail discards outer List-ID')
  assert.equal(merged.get('message-id'), '<inner@example.org>')
  assert.equal(merged.get('chat-delete'), '<inner-delete@example.net>', 'protected hidden headers are trusted')
  assert.equal(merged.get('chat-edit'), undefined, 'unprotected outer hidden headers are stripped')
  assert.equal(merged.get('x-custom'), undefined, 'hp empty value clears earlier ordinary header')

  const withoutHp = mergeProtectedHeaders(
    new Map([
      ['subject', 'Outer'],
      ['date', 'Outer date'],
      ['x-custom', 'outer'],
      ['chat-delete', '<outer-delete@example.net>'],
    ]),
    new Map([
      ['subject', 'Inner'],
      ['date', ''],
      ['x-custom', ''],
      ['chat-delete', '<inner-delete@example.net>'],
      ['content-type', 'text/plain; charset=utf-8'],
    ]),
  )
  assert.equal(withoutHp.get('subject'), 'Inner')
  assert.equal(withoutHp.has('date'), false, 'empty protected header still clears outer value')
  assert.equal(withoutHp.get('x-custom'), 'outer', 'empty ordinary header does not erase outer value')
  assert.equal(withoutHp.get('chat-delete'), '<inner-delete@example.net>')
})

test('Autocrypt header parser enforces syntax, ignores invalid headers and uses the last valid one', async () => {
  const first = await keyPair('contact@example.net')
  const second = await keyPair('contact@example.net')

  const canonical = parseAutocryptHeader(
    `addr=contact@example.net; prefer-encrypt=mutual; keydata=${first.publicB64}`,
    'contact@example.net',
  )
  assert.equal(canonical.addr, 'contact@example.net')
  assert.equal(canonical.keydata, first.publicB64)
  assert.equal(canonical.preferEncrypt, true)

  const loose = parseAutocryptHeader(
    `ADDR=Contact@Example.Net; _extension=yes; PREFER-ENCRYPT=mutual; KEYDATA= ${first.publicB64.slice(0, 40)} \r\n ${first.publicB64.slice(40)}`,
    'contact@example.net',
  )
  assert.deepEqual(loose, canonical, 'attribute names/values are case-insensitive and whitespace is ignored')

  assert.equal(parseAutocryptHeader(`addr=contact@example.net; unknown=1; keydata=${first.publicB64}`, 'contact@example.net'), undefined)
  assert.equal(parseAutocryptHeader(`addr=contact@example.net; prefer-encrypt=never; keydata=${first.publicB64}`, 'contact@example.net'), undefined)
  assert.equal(parseAutocryptHeader(`addr=other@example.net; keydata=${first.publicB64}`, 'contact@example.net'), undefined)
  assert.equal(parseAutocryptHeader(`addr=contact@example.net; keydata=not*base64`, 'contact@example.net'), undefined)

  const chosen = parseAutocryptHeaders([
    `addr=contact@example.net; prefer-encrypt=mutual; keydata=${first.publicB64}`,
    'addr=contact@example.net; broken',
    `addr=contact@example.net; keydata=${second.publicB64}`,
    `addr=contact@example.net; invalid=yes; keydata=${first.publicB64}`,
  ], 'contact@example.net')
  assert.equal(chosen.keydata, second.publicB64, 'last valid header wins; trailing invalid header is ignored')
  assert.equal(chosen.preferEncrypt, false, 'missing preference is nopreference')
})

test('keyupdate refreshes the pinned key without creating chat or reply mail', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net', { date: new Date(Date.now() - 120_000) })
  const refreshedPrivate = await contact.privateKey.addSubkey({
    type: 'ecc',
    curve: 'curve25519',
    date: new Date(),
  })
  const refreshedPublicArmored = refreshedPrivate.toPublic().armor()
  const refreshedPublicB64 = publicKeyToBase64(refreshedPublicArmored)
  assert.notEqual(refreshedPublicB64, contact.publicB64)
  assert.equal(await keyFingerprint(refreshedPublicB64), contact.fingerprint)

  const h = harness(contact.fingerprint, { debugMode: true }, contact.publicArmored)
  const bridge = await createBridge(h.ctx, h.cfg, {
    identity: bot, sender: h.sender, log: () => {},
  })
  await bridge.process(keyupdateMail(refreshedPublicArmored))

  assert.equal(h.prompts.length, 0, 'keyupdate never becomes a session prompt')
  assert.equal(h.sent.length, 0, 'keyupdate does not generate a chat reply')
  const state = h.values.get('autocrypt.state')
  assert.equal(state.peers['contact@example.net'].keydata, refreshedPublicB64)
  assert.equal((await bridge.getStatus()).learnedFingerprint, contact.fingerprint)
  assert.ok(bridge.getDebugLog().entries.some((entry) => entry.event === 'keyupdate'))

  // Outbound mail now uses the refreshed encryption subkey, not just the
  // original pinned bootstrap key.
  await bridge.process(contactMail({ publicB64: refreshedPublicB64 }, {
    text: '!status',
    messageId: '<after-keyupdate@example.net>',
  }))
  assert.equal(h.sent.length, 1)
  await decryptSent(h.sent[0], bot)
  const armored = extractArmored(h.sent[0].raw)
  await assert.rejects(() => decryptMessage(armored, { privateKey: contact.privateKey }, bot.publicB64))
})

test('MDN falls back to self-only encryption when the contact has no usable encryption key', async () => {
  const bot = await keyPair('bot@example.org')
  // A signing-only key matches the pin but cannot receive an encrypted MDN.
  const signingOnly = await keyPair('contact@example.net', { subkeys: [] })
  const h = harness(signingOnly.fingerprint)
  const bridge = await createBridge(h.ctx, h.cfg, {
    identity: bot, sender: h.sender, log: () => {},
  })

  await bridge.process(contactMail(signingOnly, {
    text: 'no reply output',
    messageId: '<self-only-mdn@example.net>',
    headers: ['Chat-Disposition-Notification-To: contact@example.net'],
  }))

  assert.equal(h.sent.length, 1, 'only the self-only MDN is sent')
  assert.equal(h.sent[0].to, 'bot@example.org')
  assert.equal(h.sent[0].options.envelopeFrom, '')
  const outer = parseRawHeaders(h.sent[0].raw)
  assert.equal(outer.get('from'), 'bot@example.org')
  assert.equal(outer.get('to'), '"hidden-recipients": ;')
  assert.equal(outer.get('subject'), '[...]')
  assert.equal(outer.get('chat-version'), undefined)
  const inner = parseRawHeaders(await decryptSent(h.sent[0], bot))
  assert.equal(inner.get('to'), '<bot@example.org>')
  assert.equal(inner.get('subject'), 'Receipt Notification')
  assert.equal(inner.get('auto-submitted'), 'auto-replied')
  assert.equal(inner.get('chat-version'), '1.0')
  const parsed = parseDispositionNotification(await decryptSent(h.sent[0], bot))
  assert.equal(parsed.action, 'displayed')
  assert.equal(parsed.originalMessageID, '<self-only-mdn@example.net>')

  const disabled = harness(signingOnly.fingerprint, { emailReadReceipts: false })
  const disabledBridge = await createBridge(disabled.ctx, disabled.cfg, {
    identity: bot, sender: disabled.sender, log: () => {},
  })
  await disabledBridge.process(contactMail(signingOnly, {
    text: 'no reply output',
    messageId: '<disabled-mdn@example.net>',
    headers: ['Chat-Disposition-Notification-To: contact@example.net'],
  }))
  assert.equal(disabled.sent.length, 0, 'read receipts disabled sends no MDN')
})


test('!peek renders tool activity and text while omitting reasoning and empty rows', () => {
  const messages = [
    { id: 'user-1', type: 'user', content: [] },
    { id: 'assistant-reasoning', type: 'assistant', content: [{ type: 'reasoning', text: 'private thought' }] },
    {
      id: 'assistant-tool',
      type: 'assistant',
      content: [{ type: 'tool', state: { tool: 'read_file', input: { path: 'src/app.js' } } }],
    },
    { id: 'assistant-text', type: 'assistant', content: [{ type: 'text', text: 'Visible answer' }] },
    { id: 'assistant-empty', type: 'assistant', content: [] },
  ]
  const rendered = formatPeek(messages, 2)
  assert.match(rendered, /Last 2 message\(s\):/)
  assert.match(rendered, /\[assistant\] read_file\(\{"path":"src\/app\.js"\}\)/)
  assert.match(rendered, /\[assistant\] Visible answer/)
  assert.doesNotMatch(rendered, /private thought/)
  assert.doesNotMatch(rendered, /no text/)
  assert.match(
    formatPeek([{ id: 'only-reasoning', type: 'assistant', content: [{ type: 'reasoning', text: 'x' }] }]),
    /No session messages are available yet\./,
  )
})
