import test from 'node:test'
import assert from 'node:assert/strict'
import * as openpgp from 'openpgp'
import { simpleParser } from 'mailparser'
import { createBridge } from '../src/bridge.js'
import { loadConfig } from '../src/config.js'
import { decryptMessage, keyFingerprint } from '../src/crypto.js'
import { armorToBase64, autocryptHeader } from '../src/headers.js'
import { extractArmored, parseRawHeaders } from '../src/mime.js'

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

const BOT = await keyPair('bot@example.org')
const CONTACT = await keyPair('contact@example.net')
const CONTACT_FPR = await keyFingerprint(CONTACT.publicB64)

function harness({ state = {} } = {}) {
  const cfg = loadConfig({
    address: 'bot@example.org',
    displayName: 'Bridge',
    imapHost: 'imap.example.org',
    imapPassword: 'imap-secret',
    smtpHost: 'smtp.example.org',
    smtpPassword: 'smtp-secret',
    pinnedContact: 'contact@example.net',
    pinnedFingerprint: CONTACT_FPR,
    remoteMode: 'autocrypt',
    debugMode: true,
    generateKey: false,
    attachmentDir: '/tmp/opencode-autocrypt-bridge-watch-routing',
  }, {})
  cfg.remote.progressIntervalMs = 0
  const sessions = [
    {
      id: 'session-74',
      title: 'CVeditor',
      projectID: 'project-1',
      location: { directory: '/work/cveditor' },
      time: { created: 10, updated: 20 },
    },
    {
      id: 'session-79',
      title: 'Tiny-tickets',
      projectID: 'project-1',
      location: { directory: '/work/tiny-tickets' },
      time: { created: 20, updated: 30 },
    },
  ]
  const values = new Map()
  values.set('autocrypt.state', {
    sessions: { 'contact@example.net': 'session-79' },
    peers: { 'contact@example.net': { keydata: CONTACT.publicB64 } },
    seen: [],
    threads: { 'thread-79@example.net': 'session-79' },
    sessionContacts: { 'session-79': 'contact@example.net' },
    meta: { [`welcome:contact@example.net:${CONTACT_FPR}`]: Date.now() },
    handshake: { established: true, verified: false, phase: 'established', lastError: '' },
    watches: {},
    pending: {},
    questions: {},
    sent: {},
    outbox: [],
    aliases: { 'session-74': 74, 'session-79': 79 },
    nextAlias: 80,
    ...state,
  })
  const prompts = []
  const lastPrompt = new Map()
  const ctx = {
    storage: {
      async get(key) { return values.get(key) },
      async set(key, value) { values.set(key, value) },
    },
    session: {
      async create() { return sessions[0] },
      async get({ sessionID }) {
        const found = sessions.find((entry) => entry.id === sessionID)
        if (!found) throw new Error(`Unknown session ${sessionID}`)
        return found
      },
      async list() { return { data: sessions } },
      async prompt(input) {
        prompts.push(input)
        const id = input.id || `user-${prompts.length}`
        lastPrompt.set(input.sessionID, { id, text: input.text })
        return { id }
      },
      async wait() {},
      async context({ sessionID }) {
        const prompt = lastPrompt.get(sessionID)
        if (!prompt) return []
        return [
          { id: prompt.id, type: 'user', content: [] },
          {
            id: `assistant-${sessionID}`,
            type: 'assistant',
            content: [{ type: 'text', text: `Milestone status from ${sessionID}` }],
          },
        ]
      },
    },
    event: { subscribe() { return (async function* () {})() } },
    location: { directory: '/work/tiny-tickets' },
  }
  const sent = []
  const sender = {
    async send(raw, to, sendOptions = {}) {
      sent.push({ raw: raw.toString('utf8'), to, options: sendOptions })
    },
  }
  return { cfg, ctx, values, sessions, prompts, sent, sender }
}

function contactMail({
  subject = 'Re: Message from Bridge',
  text = 'hello',
  messageId,
  inReplyTo = '',
}) {
  return Buffer.from([
    'From: Contact <contact@example.net>',
    'To: <bot@example.org>',
    `Subject: ${subject}`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: ${messageId}`,
    ...(inReplyTo ? [`In-Reply-To: ${inReplyTo}`, `References: ${inReplyTo}`] : []),
    `Autocrypt: ${autocryptHeader('contact@example.net', CONTACT.publicB64, true)}`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: 7bit',
    '',
    text,
    '',
  ].join('\r\n'))
}

async function decryptOuter(entry) {
  const armored = extractArmored(entry.raw)
  assert.ok(armored)
  const result = await decryptMessage(armored, BOT, BOT.publicB64)
  return { data: result.data, parsed: await simpleParser(result.data) }
}

test('!watch remaps its confirmation thread to the watched session before replies arrive', async () => {
  const h = harness()
  const bridge = await createBridge(h.ctx, h.cfg, {
    identity: BOT,
    sender: h.sender,
    log: () => {},
  })

  // The !watch command arrives in a thread that previously routed to #79.
  assert.equal(await bridge.process(contactMail({
    messageId: '<watch-command@example.net>',
    inReplyTo: '<thread-79@example.net>',
    text: '!watch #74',
  })), true)
  assert.equal(h.prompts.length, 0)
  assert.equal(h.sent.length, 1)
  const state = h.values.get('autocrypt.state')
  assert.equal(state.watches['contact@example.net'].sessionID, 'session-74')

  const confirmation = h.sent[0]
  const confirmationOuter = parseRawHeaders(confirmation.raw)
  const confirmationInner = await decryptOuter(confirmation)
  assert.equal(confirmationOuter.get('subject'), '[...]')
  assert.match(confirmationInner.parsed.subject, /\[session:session-74\]$/)
  assert.match(String(confirmationInner.parsed.text), /Watching session session-74 \(#74\)/)
  assert.match(String(confirmationInner.parsed.text), /!use <session> or !default/)
  assert.doesNotMatch(String(confirmationInner.parsed.text), /\[session:session-79\]/)
  const confirmationID = confirmationOuter.get('message-id').replace(/[<>]/g, '')
  assert.equal(state.threads[confirmationID], 'session-74')
  assert.equal(state.threads['watch-command@example.net'], 'session-74')

  // Delta Chat replies to the confirmation. Use a neutral subject here so only
  // the remapped thread header can route it to the watched session.
  assert.equal(await bridge.process(contactMail({
    subject: 'Re: Message from Bridge',
    messageId: '<milestone-status@example.net>',
    inReplyTo: confirmationOuter.get('message-id'),
    text: 'Milestone status',
  })), true)
  assert.equal(h.prompts.length, 1)
  assert.equal(h.prompts[0].sessionID, 'session-74')
  assert.equal(h.prompts[0].text.trim(), 'Milestone status')
  assert.equal(h.prompts.filter((entry) => entry.sessionID === 'session-79').length, 0)

  assert.equal(h.sent.length, 2)
  const answer = await decryptOuter(h.sent[1])
  assert.equal(parseRawHeaders(h.sent[1].raw).get('subject'), '[...]')
  assert.match(answer.parsed.subject, /\[session:session-74\]$/)
  assert.match(String(answer.parsed.text), /Milestone status from session-74/)

  const events = bridge.getDebugLog({ after: 0, limit: 500 }).entries
  const routes = events.filter((entry) => entry.area === 'routing' && entry.event === 'resolved')
  assert.ok(routes.length >= 2)
  assert.match(routes[0].detail, /session=session-79/)
  assert.match(routes[1].detail, /session=session-74/)
  assert.match(routes[1].detail, /reason=thread/)
})

test('switching sessions refreshes an existing watch to the active session', async () => {
  const h = harness({
    state: {
      watches: {
        'contact@example.net': {
          sessionID: 'session-74',
          inReplyTo: '<old-watch@example.net>',
          subject: 'Old watch thread',
          at: 1,
        },
      },
    },
  })
  const bridge = await createBridge(h.ctx, h.cfg, {
    identity: BOT,
    sender: h.sender,
    log: () => {},
  })

  await bridge.bindSession('session-79')
  let watch = h.values.get('autocrypt.state').watches['contact@example.net']
  assert.equal(watch.sessionID, 'session-79')
  assert.equal(watch.inReplyTo, undefined)
  assert.equal(watch.subject, undefined)

  assert.equal(await bridge.process(contactMail({
    messageId: '<use-74@example.net>',
    text: '!use #74',
  })), true)
  watch = h.values.get('autocrypt.state').watches['contact@example.net']
  assert.equal(watch.sessionID, 'session-74')
  assert.equal(watch.inReplyTo, undefined)
  assert.equal(watch.subject, undefined)

  h.ctx.session.create = async () => ({
    id: 'session-80',
    title: 'New project',
    projectID: 'project-1',
    location: { directory: '/work/cveditor' },
    time: { created: 30, updated: 40 },
  })
  await bridge.createAndBindSession('New project', '/work/cveditor')
  watch = h.values.get('autocrypt.state').watches['contact@example.net']
  assert.equal(watch.sessionID, 'session-80')
  assert.equal(watch.inReplyTo, undefined)
  assert.equal(watch.subject, undefined)
})
