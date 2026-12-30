import test from 'node:test'
import assert from 'node:assert/strict'
import * as openpgp from 'openpgp'
import { createBridge } from '../src/bridge.js'
import { keyFingerprint } from '../src/crypto.js'
import { loadConfig } from '../src/config.js'
import { armorToBase64, autocryptHeader } from '../src/headers.js'
import { allInnerHeaders, decryptText } from './helpers.js'

async function keyPair(email) {
  const pair = await openpgp.generateKey({
    type: 'ecc',
    curve: 'curve25519',
    userIDs: [{ name: email.split('@')[0], email }],
    format: 'object',
  })
  const publicB64 = armorToBase64(pair.publicKey.armor())
  return { privateKey: pair.privateKey, publicB64, fingerprint: await keyFingerprint(publicB64) }
}

async function waitUntil(check, timeoutMs = 3000) {
  const started = Date.now()
  while (!check()) {
    if (Date.now() - started > timeoutMs) throw new Error('condition timed out')
    await new Promise((resolve) => setTimeout(resolve, 5))
  }
}

let counter = 0
function contactMail(contact, text, subject = 'Queue test') {
  counter += 1
  return Buffer.from([
    'From: Contact <contact@example.net>',
    'To: <bot@example.org>',
    `Subject: ${subject}`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: <queue-steer-${counter}@example.net>`,
    `Autocrypt: ${autocryptHeader('contact@example.net', contact.publicB64, true)}`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: 7bit',
    '',
    text,
    '',
  ].join('\r\n'))
}

function harness(contact, { context, manualWait = false } = {}) {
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
    attachmentDir: `/tmp/opencode-ac-queue-${process.pid}`,
  }, {})
  cfg.remote.progressIntervalMs = 0
  let messages = context || []
  const values = new Map()
  values.set('autocrypt.state', {
    sessions: { 'contact@example.net': 'session-1' },
    peers: { 'contact@example.net': { keydata: contact.publicB64, preferEncrypt: true, seenAt: 1, autocrypt: true } },
    seen: [],
    threads: {},
    sessionContacts: { 'session-1': 'contact@example.net' },
    meta: {},
    handshake: { established: true, verified: true, phase: 'established', lastError: '' },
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
    title: 'Queue and steer',
    projectID: 'project-1',
    location: { directory: '/tmp' },
    time: { created: 10, updated: 20 },
  }
  const prompts = []
  const waits = []
  const releases = []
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
        return { id: input.id, delivery: input.delivery }
      },
      async wait() {
        waits.push(Date.now())
        if (!manualWait) return
        await new Promise((resolve) => releases.push(resolve))
      },
      async context() {
        if (typeof messages === 'function') return messages(prompts)
        return messages
      },
    },
    event: { subscribe() { return (async function* () {})() } },
    location: { directory: '/tmp' },
  }
  const sent = []
  const sender = {
    async send(raw, to, options = {}) { sent.push({ raw: raw.toString('utf8'), to, options }) },
  }
  return {
    cfg, ctx, values, sent, sender, prompts, waits, releases, session,
    setMessages(value) { messages = value },
  }
}

function sessionReply(promptInput, assistantText, extra = []) {
  return [
    { id: promptInput.id, type: 'user', content: [{ type: 'text', text: promptInput.text }] },
    { id: `assistant-${promptInput.id}`, type: 'assistant', content: [{ type: 'text', text: assistantText }] },
    ...extra,
  ]
}

test('!queue preserves multiline instructions, forces queue delivery and sends one terminal answer', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net')
  const h = harness(contact)
  h.setMessages((prompts) => prompts.length ? sessionReply(prompts[0], 'Queued answer') : [])
  const bridge = await createBridge(h.ctx, h.cfg, { identity: bot, sender: h.sender, log: () => {} })

  await bridge.process(contactMail(contact, '!queue\nline one\nline two'))

  assert.equal(h.prompts.length, 1)
  assert.equal(h.prompts[0].delivery, 'queue')
  assert.equal(h.prompts[0].text, 'line one\nline two')
  assert.equal(h.sent.length, 2, 'queue acknowledgement plus one terminal answer')
  const headers = await allInnerHeaders(h.sent, bot)
  assert.equal(headers[0].get('x-opencode-command'), 'session-command')
  assert.match(await decryptText(h.sent[0], bot), /Instruction queued for session session-1\. You will receive one answer when it completes\./)
  assert.equal(headers.filter((entry) => entry.get('x-opencode-command')).length, 1)
  assert.equal(headers.filter((entry) => entry.get('x-opencode-notice')).length, 0)
  const terminalIndexes = headers
    .map((entry, index) => ({ entry, index }))
    .filter(({ entry }) => !entry.get('x-opencode-command') && !entry.get('x-opencode-notice'))
  assert.equal(terminalIndexes.length, 1)
  assert.match(await decryptText(h.sent[terminalIndexes[0].index], bot), /Queued answer/)
  assert.match(headers[terminalIndexes[0].index].get('subject'), /\[session:session-1\]/)
})

test('!steer preserves multiline instructions and forces steer delivery without an idle acknowledgement', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net')
  const h = harness(contact)
  h.setMessages((prompts) => prompts.length ? sessionReply(prompts[0], 'Steered answer') : [])
  const bridge = await createBridge(h.ctx, h.cfg, { identity: bot, sender: h.sender, log: () => {} })

  await bridge.process(contactMail(contact, '!steer focus\non tests\nand report back'))

  assert.equal(h.prompts.length, 1)
  assert.equal(h.prompts[0].delivery, 'steer')
  assert.equal(h.prompts[0].text, 'focus\non tests\nand report back')
  assert.equal(h.sent.length, 1, 'idle steer has only the terminal answer')
  assert.match(await decryptText(h.sent[0], bot), /Steered answer/)
})

test('empty !queue and !steer instructions return usage errors without prompting', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net')
  const h = harness(contact)
  const bridge = await createBridge(h.ctx, h.cfg, { identity: bot, sender: h.sender, log: () => {} })

  await bridge.process(contactMail(contact, '!queue'))
  await bridge.process(contactMail(contact, '!steer   '))
  assert.equal(h.prompts.length, 0)
  assert.equal(h.sent.length, 2)
  const headers = await allInnerHeaders(h.sent, bot)
  assert.equal(headers[0].get('x-opencode-command'), 'error')
  assert.equal(headers[1].get('x-opencode-command'), 'error')
  assert.match(await decryptText(h.sent[0], bot), /Usage: !queue <instruction>/)
  assert.match(await decryptText(h.sent[1], bot), /Usage: !steer <instruction>/)
})

test('disabled bridge rejects !queue and !steer with the disabled response', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net')
  const h = harness(contact)
  const bridge = await createBridge(h.ctx, h.cfg, { identity: bot, sender: h.sender, log: () => {} })
  await bridge.bindSession('none')
  h.sent.length = 0
  await bridge.process(contactMail(contact, '!queue do work'))
  await bridge.process(contactMail(contact, '!steer do work'))
  assert.equal(h.prompts.length, 0)
  assert.equal(h.sent.length, 2)
  const headers = await allInnerHeaders(h.sent, bot)
  assert.equal(headers[0].get('x-opencode-command'), 'session-disabled')
  assert.equal(headers[1].get('x-opencode-command'), 'session-disabled')
})

test('!steer while busy is acknowledged and both prompts get exactly one scoped terminal mail', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net')
  const h = harness(contact, { manualWait: true })
  h.setMessages((prompts) => {
    if (prompts.length < 2) return []
    return [
      ...sessionReply(prompts[0], 'First answer'),
      ...sessionReply(prompts[1], 'Steered answer'),
    ]
  })
  const bridge = await createBridge(h.ctx, h.cfg, { identity: bot, sender: h.sender, log: () => {} })

  const first = bridge.process(contactMail(contact, 'start the long task'))
  await waitUntil(() => h.prompts.length === 1 && h.waits.length === 1)

  const second = bridge.process(contactMail(contact, '!steer change course'))
  await waitUntil(() => h.prompts.length === 2 && h.waits.length === 2)
  assert.equal(h.prompts[0].delivery, 'steer')
  assert.equal(h.prompts[1].delivery, 'steer')
  assert.equal(h.prompts[1].text, 'change course')
  await waitUntil(() => h.sent.length === 1)
  const steerAck = await decryptText(h.sent[0], bot)
  assert.match(steerAck, /Instruction steered into session session-1\. It will be applied before the agent's next model call; you will receive one answer when the run finishes\./)

  for (const release of h.releases) release()
  await Promise.all([first, second])

  assert.equal(h.sent.length, 3, 'one steer ack and one terminal mail per prompt')
  assert.match(await decryptText(h.sent[1], bot), /First answer/)
  assert.doesNotMatch(await decryptText(h.sent[1], bot), /Steered answer/)
  assert.match(await decryptText(h.sent[2], bot), /Steered answer/)
  assert.doesNotMatch(await decryptText(h.sent[2], bot), /First answer/)
})

test('deltas are not routed to a queued prompt before it is delivered', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net')
  const h = harness(contact, { manualWait: true })
  h.setMessages((prompts) => prompts.length ? sessionReply(prompts[0], 'Fresh progress done') : [])
  const bridge = await createBridge(h.ctx, h.cfg, { identity: bot, sender: h.sender, log: () => {} })

  const pending = bridge.process(contactMail(contact, '!queue wait for me'))
  await waitUntil(() => h.prompts.length === 1 && h.waits.length === 1)
  for (const delta of ['stale ', 'early ']) {
    await bridge.processEvent({
      type: 'session.text.delta',
      data: { sessionID: 'session-1', assistantMessageID: 'assistant-live', delta },
    })
  }
  assert.equal(h.sent.length, 1, 'only the queue acknowledgement was sent')
  await bridge.processEvent({
    type: 'session.inbox.delivered',
    data: { sessionID: 'session-1', inboxID: h.prompts[0].id },
  })
  await bridge.processEvent({
    type: 'session.text.delta',
    data: { sessionID: 'session-1', assistantMessageID: 'assistant-live', delta: 'Fresh ' },
  })
  assert.equal(h.sent.length, 2, 'progress mail starts only after delivery')
  const progress = await decryptText(h.sent[1], bot)
  assert.match(progress, /Fresh/)
  assert.doesNotMatch(progress, /stale|early/)

  h.releases[0]()
  await pending
  assert.equal(h.sent.length, 3, 'terminal mail follows the progress mail')
  assert.match(await decryptText(h.sent[2], bot), /progress done/)
})
