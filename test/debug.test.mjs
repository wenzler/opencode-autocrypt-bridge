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
const SECRETS = {
  imap: 'IMAP_SUPER_SECRET_7a1e9c5b',
  smtp: 'SMTP_SUPER_SECRET_4d2b8f1a',
  join: 'SJ_SUPER_SECRET_5c3e1d9a',
}

function harness({ debugMode = true, overrides = {}, sessions, contact = CONTACT, state = {} } = {}) {
  const cfg = loadConfig({
    address: 'bot@example.org',
    displayName: 'Bridge',
    imapHost: 'imap.example.org',
    imapPassword: SECRETS.imap,
    smtpHost: 'smtp.example.org',
    smtpPassword: SECRETS.smtp,
    pinnedContact: 'contact@example.net',
    pinnedFingerprint: CONTACT_FPR,
    remoteMode: 'autocrypt',
    secureJoinAuth: SECRETS.join,
    debugMode,
    generateKey: false,
    attachmentDir: '/tmp/opencode-autocrypt-bridge-debug-test',
    ...overrides,
  }, {})
  cfg.remote.progressIntervalMs = 0

  const allSessions = sessions || [{
    id: 'session-1',
    title: 'Phase A',
    projectID: 'project-1',
    location: { directory: '/work/alpha' },
    time: { created: 10, updated: 20 },
  }]
  const defaultSession = allSessions[0].id
  const values = new Map()
  values.set('autocrypt.state', {
    sessions: { 'contact@example.net': defaultSession },
    peers: { 'contact@example.net': { keydata: contact.publicB64 } },
    seen: [],
    threads: {},
    sessionContacts: { [defaultSession]: 'contact@example.net' },
    meta: { [`welcome:contact@example.net:${CONTACT_FPR}`]: Date.now() },
    handshake: { established: true, verified: false, phase: 'established', lastError: '' },
    watches: {},
    pending: {},
    questions: {},
    sent: {},
    outbox: [],
    aliases: {},
    nextAlias: 1,
    ...state,
  })

  const prompts = []
  const lastPromptBySession = new Map()
  const assistantTexts = new Map()
  const ctx = {
    storage: {
      async get(key) { return values.get(key) },
      async set(key, value) { values.set(key, value) },
    },
    session: {
      async create() { return allSessions[0] },
      async get({ sessionID }) {
        const found = allSessions.find((entry) => entry.id === sessionID)
        if (!found) throw new Error(`Unknown session ${sessionID}`)
        return found
      },
      async list() { return { data: allSessions } },
      async prompt(input) {
        prompts.push(input)
        const id = input.id || `user-${prompts.length}`
        lastPromptBySession.set(input.sessionID, { id, text: input.text })
        return { id }
      },
      async wait() {},
      async context({ sessionID }) {
        const prompt = lastPromptBySession.get(sessionID)
        if (!prompt) return []
        const reply = assistantTexts.get(sessionID) ?? 'Default assistant answer.'
        return [
          { id: prompt.id, type: 'user', content: [] },
          { id: `assistant-${sessionID}`, type: 'assistant', content: [{ type: 'text', text: reply }] },
        ]
      },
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
  return {
    cfg, ctx, sent, sender, values, prompts, allSessions,
    setAssistantText(sessionID, text) { assistantTexts.set(sessionID, text) },
  }
}

async function startBridge(h) {
  const bridge = await createBridge(h.ctx, h.cfg, {
    identity: BOT,
    sender: h.sender,
    log: () => {},
    startImap: async () => {},
    leaseConfirmMs: 1,
  })
  assert.equal(await bridge.start(), true)
  return bridge
}

function contactMail(contact, {
  subject = 'Debug test',
  text = 'hello',
  messageId = `<debug-${Date.now()}-${Math.random()}@example.net>`,
  inReplyTo = '',
  extraHeaders = [],
} = {}) {
  return Buffer.from([
    'From: Contact <contact@example.net>',
    'To: <bot@example.org>',
    `Subject: ${subject}`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: ${messageId}`,
    ...(inReplyTo ? [`In-Reply-To: ${inReplyTo}`, `References: ${inReplyTo}`] : []),
    `Autocrypt: ${autocryptHeader('contact@example.net', contact.publicB64, true)}`,
    ...extraHeaders,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: 7bit',
    '',
    text,
    '',
  ].join('\r\n'))
}

async function waitUntil(check, timeoutMs = 3000) {
  const started = Date.now()
  while (!check()) {
    if (Date.now() - started > timeoutMs) throw new Error('condition timed out')
    await new Promise((resolve) => setTimeout(resolve, 5))
  }
}

async function decryptEntry(entry) {
  const armored = extractArmored(entry.raw)
  assert.ok(armored, 'mail is PGP/MIME encrypted')
  const result = await decryptMessage(armored, BOT, BOT.publicB64)
  assert.equal(result.signatureVerified, true)
  return {
    data: result.data,
    headers: parseRawHeaders(result.data),
    parsed: await simpleParser(result.data),
  }
}

test('debug mode is off by default and self-tests require both debug mode and a running bridge', async () => {
  const h = harness({ debugMode: false })
  const bridge = await createBridge(h.ctx, h.cfg, {
    identity: BOT,
    sender: h.sender,
    log: () => {},
    startImap: async () => {},
  })
  assert.deepEqual(bridge.getDebugLog(), { enabled: false, entries: [], next: 0, selfTest: null })
  assert.equal((await bridge.getStatus()).debugMode, false)
  await assert.rejects(bridge.runSelfTest({ mode: 'echo' }), /Start the Autocrypt bridge/)
  await bridge.process(contactMail(CONTACT, { text: '!status' }))
  assert.deepEqual(bridge.getDebugLog().entries, [])
  assert.deepEqual(bridge.clearDebugLog(), undefined)
  assert.deepEqual(bridge.getDebugLog(), { enabled: false, entries: [], next: 0, selfTest: null })

  h.cfg.debug = true
  const h2 = harness({ debugMode: true })
  const stopped = await createBridge(h2.ctx, h2.cfg, {
    identity: BOT,
    sender: h2.sender,
    log: () => {},
    startImap: async () => {},
  })
  await assert.rejects(stopped.runSelfTest({ mode: 'echo' }), /Start the Autocrypt bridge/)
  const started = await startBridge(h2)
  await assert.rejects(started.runSelfTest({ mode: 'bogus' }), /echo or session/)
  await assert.rejects(
    started.runSelfTest({ mode: 'session', sessionID: 'missing-session' }),
    /Unknown self-test session/,
  )
  await started.stop()
})

test('debug trace redacts credentials and private keys, paginates, truncates and clears', async () => {
  const h = harness({ debugMode: true })
  const bridge = await createBridge(h.ctx, h.cfg, {
    identity: BOT,
    sender: h.sender,
    log: () => {},
  })
  const keyBlock = '-----BEGIN PRIVATE KEY-----AAAA-BBBBB-CCCCC-----END PRIVATE KEY-----'
  for (const [index, secret] of [...Object.values(SECRETS), keyBlock].entries()) {
    await bridge.process(contactMail(CONTACT, {
      subject: `leak ${secret}`,
      messageId: `<debug-redact-${index}@example.net>`,
      text: '!status',
    }))
  }

  let log = bridge.getDebugLog({ after: 0, limit: 500 })
  assert.equal(log.enabled, true)
  assert.ok(log.entries.length > 0)
  const serialized = JSON.stringify(log.entries)
  for (const secret of Object.values(SECRETS)) {
    assert.ok(!serialized.includes(secret), `${secret} must not appear in debug entries`)
  }
  assert.ok(!serialized.includes('AAAA-BBBBB-CCCCC'))
  assert.ok(serialized.includes('[redacted]'))
  assert.ok(serialized.includes('[redacted private key]'))
  assert.ok(log.next > 0)
  const all = log

  const page = bridge.getDebugLog({ after: all.next - 1, limit: 10 })
  assert.equal(page.next, all.next)
  assert.equal(page.entries.length, 1)
  assert.equal(page.entries[0].seq, all.next)

  const limited = bridge.getDebugLog({ after: 0, limit: 2 })
  assert.equal(limited.entries.length, 2)
  assert.equal(limited.entries[1].seq, all.next)

  const huge = 'Z'.repeat(5000)
  await bridge.processEvent({ type: huge, data: { sessionID: 'session-1' } })
  log = bridge.getDebugLog({ after: all.next, limit: 500 })
  const received = log.entries.find((entry) => entry.area === 'event' && entry.event === 'received')
  assert.ok(received)
  assert.ok(received.detail.length <= 1200)
  assert.ok(received.detail.endsWith('…'))

  bridge.clearDebugLog()
  assert.deepEqual(bridge.getDebugLog(), { enabled: true, entries: [], next: 0, selfTest: null })
  await bridge.processEvent({ type: 'session.updated', data: { sessionID: 'session-1' } })
  log = bridge.getDebugLog({ after: 0, limit: 10 })
  assert.equal(log.entries.length, 1)
  assert.equal(log.entries[0].seq, 1)
  assert.equal(log.next, 1)
  await bridge.stop()
})

test('echo self-test loops one encrypted probe through the bridge account and completes once', async () => {
  const h = harness({ debugMode: true })
  const bridge = await startBridge(h)
  try {
    const started = await bridge.runSelfTest({ mode: 'echo', text: 'debug echo ping' })
    assert.equal(started.started, true)
    assert.equal(started.mode, 'echo')
    assert.match(started.probeID, /^[0-9a-f-]{36}$/)
    assert.equal(started.sessionID, '')
    assert.equal(h.sent.length, 1)

    const probe = h.sent[0]
    assert.equal(probe.to, 'bot@example.org')
    const probeDecrypted = await decryptEntry(probe)
    assert.equal(probeDecrypted.headers.get('x-opencode-debug-probe'), started.probeID)
    assert.equal(probeDecrypted.headers.get('x-opencode-debug-mode'), 'echo')
    assert.equal(probeDecrypted.headers.get('chat-version'), '1.0')
    assert.equal(probeDecrypted.headers.get('from'), '"Bridge" <bot@example.org>')
    assert.equal(probeDecrypted.headers.get('to'), '<bot@example.org>')
    assert.match(probeDecrypted.headers.get('content-type'), /protected-headers="v1"/)
    assert.match(probeDecrypted.headers.get('content-type'), /hp="cipher"/)
    assert.match(String(probeDecrypted.parsed.text), /debug echo ping/)
    assert.equal(bridge.getDebugLog().selfTest.state, 'sent')

    assert.equal(await bridge.process(probe.raw), true)
    assert.equal(h.sent.length, 2)
    assert.equal(bridge.getDebugLog().selfTest.state, 'reply-sent')
    const echo = h.sent[1]
    assert.equal(echo.to, 'bot@example.org')
    const echoDecrypted = await decryptEntry(echo)
    assert.equal(echoDecrypted.headers.get('x-opencode-debug-echo'), started.probeID)
    assert.equal(echoDecrypted.headers.get('in-reply-to'), parseRawHeaders(probeDecrypted.data).get('message-id'))
    assert.match(String(echoDecrypted.parsed.text), /debug echo ping/)
    assert.match(String(echoDecrypted.parsed.text), /echo received/)

    assert.equal(await bridge.process(echo.raw), true)
    let selfTest = bridge.getDebugLog().selfTest
    assert.equal(selfTest.state, 'complete')
    assert.equal(selfTest.mode, 'echo')
    assert.equal(selfTest.outputs, 1)
    assert.equal(selfTest.lastError, '')
    assert.ok(selfTest.roundTripMs >= 0)
    const events = bridge.getDebugLog({ after: 0, limit: 500 }).entries
    assert.ok(events.some((entry) => entry.area === 'selftest' && entry.event === 'probe-received'))
    assert.ok(events.some((entry) => entry.area === 'selftest' && entry.event === 'echo-reply'))
    assert.ok(events.some((entry) => entry.area === 'selftest' && entry.event === 'complete'))

    assert.equal(await bridge.process(echo.raw), true)
    assert.equal(h.sent.length, 2, 'replayed echo reply is ignored')
    selfTest = bridge.getDebugLog().selfTest
    assert.equal(selfTest.state, 'complete')
    assert.equal(selfTest.outputs, 1)
  } finally {
    await bridge.stop()
  }
})

test('session self-test routes a probe through a session and mails the terminal answer back', async () => {
  const h = harness({ debugMode: true })
  h.setAssistantText('session-1', 'Session self-test completed successfully.')
  const bridge = await startBridge(h)
  try {
    const started = await bridge.runSelfTest({
      mode: 'session',
      sessionID: '#1',
      text: 'debug session pipeline',
    })
    assert.equal(started.mode, 'session')
    assert.equal(started.sessionID, 'session-1')
    assert.equal(h.sent.length, 1)

    const probe = h.sent[0]
    const probeDecrypted = await decryptEntry(probe)
    assert.equal(probeDecrypted.headers.get('x-opencode-debug-probe'), started.probeID)
    assert.match(probeDecrypted.headers.get('subject'), /\[session:session-1\]/)

    assert.equal(await bridge.process(probe.raw), true)
    await waitUntil(() => h.sent.length === 2)
    assert.equal(h.prompts.length, 1)
    assert.equal(h.prompts[0].sessionID, 'session-1')
    assert.equal(h.prompts[0].text, 'debug session pipeline')
    assert.equal(h.prompts[0].metadata.source, 'autocrypt-debug-selftest')
    assert.equal(h.prompts[0].metadata.from, 'bot@example.org')

    const resultMail = h.sent[1]
    assert.equal(resultMail.to, 'bot@example.org')
    const resultDecrypted = await decryptEntry(resultMail)
    assert.equal(resultDecrypted.headers.get('x-opencode-debug-result'), started.probeID)
    assert.match(resultDecrypted.headers.get('subject'), /\[session:session-1\]/)
    assert.match(String(resultDecrypted.parsed.text), /\[Debug self-test session session-1\]/)
    assert.match(String(resultDecrypted.parsed.text), /Session self-test completed successfully\./)

    assert.equal(await bridge.process(resultMail.raw), true)
    const selfTest = bridge.getDebugLog().selfTest
    assert.equal(selfTest.state, 'complete')
    assert.equal(selfTest.mode, 'session')
    assert.equal(selfTest.outputs, 1)
    assert.equal(selfTest.sessionID, 'session-1')
    const events = bridge.getDebugLog({ after: 0, limit: 500 }).entries
    assert.ok(events.some((entry) => entry.area === 'selftest' && entry.event === 'session-prompt'))
    assert.ok(events.some((entry) => entry.area === 'selftest' && entry.event === 'session-reply'))
    assert.ok(events.some((entry) => entry.area === 'selftest' && entry.event === 'complete'))
    assert.equal(
      h.values.get('autocrypt.state').sessionContacts['session-1'],
      'contact@example.net',
      'self-recipient self-test mail must not overwrite the session contact',
    )
  } finally {
    await bridge.stop()
  }
})

test('session self-test is non-blocking, waits for queued delivery and sends no early progress', async () => {
  const h = harness({ debugMode: true })
  h.setAssistantText('session-1', 'Queued self-test answer.')
  let releaseWait
  const waits = []
  h.ctx.session.wait = async () => {
    waits.push(Date.now())
    await new Promise((resolve) => { releaseWait = resolve })
  }
  const prompt = h.ctx.session.prompt.bind(h.ctx.session)
  h.ctx.session.prompt = async (input) => {
    const result = await prompt(input)
    return {
      ...result,
      delivery: input.metadata?.source === 'autocrypt-debug-selftest' ? 'queue' : input.delivery,
    }
  }
  const bridge = await startBridge(h)
  try {
    await bridge.runSelfTest({ mode: 'session', sessionID: 'session-1', text: 'queued selftest' })
    const probe = h.sent[0]
    assert.equal(await bridge.process(probe.raw), true, 'probe handling returns without awaiting the session run')
    await waitUntil(() => h.prompts.length === 1 && waits.length === 1)
    assert.equal(bridge.getDebugLog().selfTest.state, 'session-running')

    await bridge.processEvent({
      type: 'session.text.delta',
      data: { sessionID: 'session-1', assistantMessageID: 'assistant-selftest', delta: 'Early ' },
    })
    await bridge.processEvent({ type: 'session.reasoning.delta', data: { sessionID: 'session-1' } })
    assert.equal(h.sent.length, 1, 'queued self-test emits no progress before delivery')

    await bridge.processEvent({
      type: 'session.inbox.delivered',
      data: { sessionID: 'session-1', inboxID: h.prompts[0].id },
    })
    await bridge.processEvent({
      type: 'session.text.delta',
      data: { sessionID: 'session-1', assistantMessageID: 'assistant-selftest', delta: 'Delivered ' },
    })
    await waitUntil(() => h.sent.length === 2)
    const progress = await decryptEntry(h.sent[1])
    assert.match(String(progress.parsed.text), /Delivered/)
    assert.doesNotMatch(String(progress.parsed.text), /Early/)

    releaseWait()
    await waitUntil(() => h.sent.length === 3)
    const resultMail = h.sent[2]
    assert.equal(resultMail.to, 'bot@example.org')
    assert.equal(
      h.values.get('autocrypt.state').sessionContacts['session-1'],
      'contact@example.net',
      'self-test progress and result mail must not overwrite the session contact',
    )
    assert.equal(await bridge.process(resultMail.raw), true)
    assert.equal(bridge.getDebugLog().selfTest.state, 'complete')
  } finally {
    await bridge.stop()
  }
})

test('stopping the bridge aborts a pending session self-test wait', async () => {
  const h = harness({ debugMode: true })
  h.ctx.session.wait = () => new Promise(() => {})
  const bridge = await startBridge(h)
  await bridge.runSelfTest({ mode: 'session', sessionID: 'session-1', text: 'stop selftest' })
  assert.equal(await bridge.process(h.sent[0].raw), true)
  await waitUntil(() => h.prompts.length === 1)
  await bridge.stop()
  const selfTest = bridge.getDebugLog().selfTest
  assert.equal(selfTest.state, 'failed')
  assert.match(selfTest.lastError, /stopping/i)
})

test('ordinary mail from the bridge address stays rejected and spoofed probe IDs are not accepted', async () => {
  const h = harness({ debugMode: true })
  const bridge = await startBridge(h)
  try {
    const selfMail = (extraHeaders = []) => Buffer.from([
      'From: Bridge <bot@example.org>',
      'To: <bot@example.org>',
      'Subject: Self mail',
      `Date: ${new Date().toUTCString()}`,
      `Message-ID: <self-${Math.random()}@example.org>`,
      `Autocrypt: ${autocryptHeader('bot@example.org', BOT.publicB64, true)}`,
      ...extraHeaders,
      'MIME-Version: 1.0',
      'Content-Type: text/plain; charset=utf-8',
      'Content-Transfer-Encoding: 7bit',
      '',
      '!status',
      '',
    ].join('\r\n'))
    assert.equal(await bridge.process(selfMail()), true)
    assert.equal(await bridge.process(selfMail(['X-OpenCode-Debug-Probe: not-an-active-probe'])), true)
    assert.equal(h.sent.length, 0, 'ordinary and forged self mail is rejected in debug mode')

    const started = await bridge.runSelfTest({ mode: 'echo', text: 'probe ownership' })
    assert.equal(h.sent.length, 1)
    const probe = h.sent[0]

    const spoof = contactMail(CONTACT, {
      messageId: '<spoof-probe@example.net>',
      text: '!status',
      extraHeaders: [`X-OpenCode-Debug-Probe: ${started.probeID}`],
    })
    assert.equal(await bridge.process(spoof), true)
    assert.equal(bridge.getDebugLog().selfTest.state, 'sent', 'probe is not consumed by another sender')
    assert.equal(h.sent.length, 2, 'the spoofed probe is handled as an ordinary pinned command')
    const reply = await decryptEntry(h.sent[1])
    assert.equal(reply.headers.has('x-opencode-debug-echo'), false)
    assert.match(String(reply.parsed.text), /Email-bound session/)

    assert.equal(await bridge.process(selfMail(['X-OpenCode-Debug-Probe: wrong-id'])), true)
    assert.equal(bridge.getDebugLog().selfTest.state, 'sent')
    assert.equal(h.sent.length, 2)

    assert.equal(await bridge.process(probe.raw), true)
    assert.equal(h.sent.length, 3)
    assert.equal(bridge.getDebugLog().selfTest.state, 'reply-sent')
  } finally {
    await bridge.stop()
  }
})

test('encrypted replies carry protected inner routing and receipt headers', async () => {
  const h = harness({ debugMode: false })
  h.setAssistantText('session-1', 'Header protection check.')
  const bridge = await createBridge(h.ctx, h.cfg, {
    identity: BOT,
    sender: h.sender,
    log: () => {},
  })
  const inbound = contactMail(CONTACT, {
    messageId: '<protected-inbound@example.net>',
    subject: 'Protected headers',
    text: 'check headers',
  })
  assert.equal(await bridge.process(inbound), true)
  assert.equal(h.sent.length, 1)
  const outer = parseRawHeaders(h.sent[0].raw)
  const inner = await decryptEntry(h.sent[0])
  assert.match(inner.headers.get('content-type'), /^text\/plain; charset=utf-8/)
  assert.match(inner.headers.get('content-type'), /protected-headers="v1"/)
  assert.match(inner.headers.get('content-type'), /hp="cipher"/)
  assert.equal(inner.headers.get('from'), '"Bridge" <bot@example.org>')
  assert.equal(inner.headers.get('to'), '<contact@example.net>')
  // §5.3: outer Subject is a placeholder and outer Date is randomized; the
  // real subject/date are protected inner headers (Message-ID is shared).
  assert.equal(outer.get('subject'), '[...]')
  assert.notEqual(inner.headers.get('date'), outer.get('date'))
  assert.equal(inner.headers.get('message-id'), outer.get('message-id'))
  const innerText = inner.data.toString('utf8')
  assert.match(innerText, /HP-Outer: From: bot@example\.org/)
  assert.match(innerText, /HP-Outer: To: "hidden-recipients": ;/)
  assert.match(innerText, /HP-Outer: Subject: \[\.\.\.\]/)
  assert.match(innerText, new RegExp(`HP-Outer: Date: ${outer.get('date').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`))
  assert.match(innerText, new RegExp(`HP-Outer: Message-ID: ${outer.get('message-id').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`))
  assert.equal(inner.headers.get('in-reply-to'), '<protected-inbound@example.net>')
  assert.equal(inner.headers.get('references'), '<protected-inbound@example.net>')
  assert.equal(inner.headers.get('chat-version'), '1.0')
  assert.equal(inner.headers.get('disposition-notification-to'), 'bot@example.org')
  assert.equal(inner.headers.get('chat-disposition-notification-to'), 'bot@example.org')
  assert.equal(inner.headers.get('x-opencode-notice'), undefined)
  assert.equal(outer.get('x-opencode-notice'), undefined)
  assert.match(inner.headers.get('subject'), /\[session:session-1\]/)
  assert.match(String(inner.parsed.text), /Header protection check\./)
})
