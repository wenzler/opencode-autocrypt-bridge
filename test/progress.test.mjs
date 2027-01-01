import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, writeFile } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import * as openpgp from 'openpgp'
import { simpleParser } from 'mailparser'
import { BRIDGE_WATCH_EVENTS, createBridge } from '../src/bridge.js'
import { decryptMessage, keyFingerprint } from '../src/crypto.js'
import { loadConfig } from '../src/config.js'
import { armorToBase64, autocryptHeader } from '../src/headers.js'
import { extractArmored, parseRawHeaders } from '../src/mime.js'
import { allInnerHeaders } from './helpers.js'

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
    fingerprint: await keyFingerprint(armorToBase64(pair.publicKey.armor())),
  }
}

async function waitFor(promise, ms = 5000) {
  let timer
  try {
    await Promise.race([
      promise,
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('timeout')), ms) }),
    ])
  } finally {
    clearTimeout(timer)
  }
}

function harness(fingerprint, root, options = {}) {
  const cfg = loadConfig({
    address: 'bot@example.org',
    displayName: 'Bridge',
    imapHost: 'imap.example.org',
    imapPassword: 'test',
    smtpHost: 'smtp.example.org',
    smtpPassword: 'test',
    pinnedContact: 'contact@example.net',
    pinnedFingerprint: fingerprint,
    remoteMode: 'autocrypt',
    generateKey: false,
    attachmentDir: path.join(root, 'attachments'),
    ...options,
  }, {})
  cfg.remote.progressIntervalMs = 0

  const values = new Map()
  values.set('autocrypt.state', {
    sessions: {}, peers: {}, seen: [], threads: {}, sessionContacts: {},
    meta: { [`welcome:${cfg.pinned.contact}:${cfg.pinned.fingerprint}`]: Date.now() },
    handshake: { established: true, verified: true },
    watches: {}, pending: {}, questions: {}, sent: {},
  })
  const session = {
    id: 'session-1',
    title: 'Progress test',
    projectID: 'project-1',
    location: { directory: root },
    time: { updated: 10 },
  }
  let messages = []
  let release = () => {}
  let signalWait
  const waitCalled = new Promise((resolve) => { signalWait = resolve })
  const ctx = {
    storage: {
      async get(key) { return values.get(key) },
      async set(key, value) { values.set(key, value) },
    },
    session: {
      async create() { return session },
      async get({ sessionID }) {
        if (sessionID !== session.id) throw new Error(`Unknown session ${sessionID}`)
        return session
      },
      async list() { return { data: [session] } },
      async prompt() { return { id: 'user-message' } },
      async wait() {
        signalWait()
        return new Promise((resolve) => { release = resolve })
      },
      async context() { return messages },
    },
    event: {
      subscribe() {
        return (async function* () {})()
      },
    },
    location: { directory: root },
  }
  const sent = []
  const sender = {
    async send(raw, to, sendOptions = {}) {
      sent.push({ raw: raw.toString('utf8'), to, options: sendOptions })
    },
  }
  return {
    cfg, ctx, sent, sender, session, waitCalled,
    setMessages(value) { messages = value },
    release() { release() },
  }
}

function contactMail(contact) {
  return Buffer.from([
    'From: Contact <contact@example.net>',
    'To: <bot@example.org>',
    'Subject: Progress test',
    `Date: ${new Date().toUTCString()}`,
    'Message-ID: <progress-prompt@example.net>',
    `Autocrypt: ${autocryptHeader('contact@example.net', contact.publicB64, true)}`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: 7bit',
    '',
    'build the mockup',
    '',
  ].join('\r\n'))
}

async function decrypted(sent, index, bot) {
  const armored = extractArmored(sent[index].raw)
  assert.ok(armored, 'mail is PGP/MIME encrypted')
  const result = await decryptMessage(armored, bot, bot.publicB64)
  assert.equal(result.signatureVerified, true)
  return result.data
}

async function decryptedText(sent, index, bot) {
  const parsed = await simpleParser(await decrypted(sent, index, bot))
  return String(parsed.text || '')
}

test('subscribes to the plugin-visible assistant text stream', () => {
  assert.ok(BRIDGE_WATCH_EVENTS.includes('session.text.delta'))
  assert.ok(!BRIDGE_WATCH_EVENTS.includes('message.part.delta'))
})

test('progressive mail is throttled, final mail sends only the remainder and attaches session files', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net')
  const root = await mkdtemp(path.join(os.tmpdir(), 'opencode-ac-progress-'))
  const artifact = path.join(root, 'mockup.html')
  await writeFile(artifact, '<html><body>mockup</body></html>')

  const h = harness(contact.fingerprint, root)
  const bridge = await createBridge(h.ctx, h.cfg, {
    identity: bot, sender: h.sender, log: () => {},
  })

  const pending = bridge.process(contactMail(contact))
  await waitFor(h.waitCalled)

  h.setMessages([
    { id: 'user-message', type: 'user', content: [{ type: 'text', text: 'build the mockup' }] },
    {
      id: 'assistant-1',
      type: 'assistant',
      content: [
        { type: 'text', text: 'Working done' },
        {
          type: 'file',
          mime: 'text/html',
          filename: 'mockup.html',
          url: `file://${artifact}`,
          source: { type: 'file', path: artifact },
        },
      ],
    },
  ])

  await bridge.processEvent({
    type: 'session.text.delta',
    data: {
      sessionID: h.session.id,
      assistantMessageID: 'assistant-1',
      delta: 'Working ',
    },
  })

  h.release()
  await pending

  assert.equal(h.sent.length, 2, 'one progress mail and one final mail')
  const headers = await allInnerHeaders(h.sent, bot)
  assert.equal(headers[0].get('x-opencode-notice'), 'progress')
  assert.equal(headers[1].get('x-opencode-notice'), undefined)
  assert.equal(headers[0].get('subject'), headers[1].get('subject'), 'progress and final mail share a subject')
  assert.equal(headers[0].get('in-reply-to'), headers[1].get('in-reply-to'), 'progress and final mail share a thread')
  for (const entry of h.sent) {
    const outer = parseRawHeaders(entry.raw)
    assert.equal(outer.get('subject'), '[...]')
    assert.equal(outer.get('x-opencode-notice'), undefined)
  }

  const progressText = await decryptedText(h.sent, 0, bot)
  const finalText = await decryptedText(h.sent, 1, bot)
  assert.match(progressText, /Working/)
  assert.doesNotMatch(progressText, /done/)
  assert.match(finalText, /done/)
  assert.doesNotMatch(finalText, /Working/)
  assert.match((await decrypted(h.sent, 1, bot)).toString('utf8'), /name="mockup\.html"/)
})

test('final mail includes deltas received after the throttled progress mail', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net')
  const root = await mkdtemp(path.join(os.tmpdir(), 'opencode-ac-progress-'))

  const h = harness(contact.fingerprint, root)
  const bridge = await createBridge(h.ctx, h.cfg, {
    identity: bot, sender: h.sender, log: () => {},
  })

  const pending = bridge.process(contactMail(contact))
  await waitFor(h.waitCalled)
  h.setMessages([
    { id: 'user-message', type: 'user', content: [{ type: 'text', text: 'go' }] },
    { id: 'assistant-1', type: 'assistant', content: [{ type: 'text', text: 'Working done and more' }] },
  ])

  await bridge.processEvent({
    type: 'session.text.delta',
    data: { sessionID: h.session.id, assistantMessageID: 'assistant-1', delta: 'Working ' },
  })
  // The rest of the answer streams in inside the throttle window, so it does
  // not get its own progress mail but must still appear in the final mail.
  h.cfg.remote.progressIntervalMs = 60_000
  await bridge.processEvent({
    type: 'session.text.delta',
    data: { sessionID: h.session.id, assistantMessageID: 'assistant-1', delta: 'done and more' },
  })
  h.release()
  await pending

  assert.equal(h.sent.length, 2)
  const progressText = await decryptedText(h.sent, 0, bot)
  const finalText = await decryptedText(h.sent, 1, bot)
  assert.match(progressText, /Working/)
  assert.doesNotMatch(progressText, /done and more/)
  assert.match(finalText, /done and more/)
  assert.doesNotMatch(finalText, /Completed in session/)
  assert.doesNotMatch(finalText, /Working/)
})

test('a run that stops for a question still mails its leading streamed output', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net')
  const root = await mkdtemp(path.join(os.tmpdir(), 'opencode-ac-progress-'))

  const h = harness(contact.fingerprint, root)
  // Keep everything inside the throttle window: no separate progress mail.
  h.cfg.remote.progressIntervalMs = 60_000
  const bridge = await createBridge(h.ctx, h.cfg, {
    identity: bot, sender: h.sender, log: () => {},
  })

  const pending = bridge.process(contactMail(contact))
  await waitFor(h.waitCalled)
  // The question ends the run before an assistant message is committed.
  h.setMessages([
    { id: 'user-message', type: 'user', content: [{ type: 'text', text: 'go' }] },
  ])
  await bridge.processEvent({
    type: 'session.text.delta',
    data: {
      sessionID: h.session.id,
      assistantMessageID: 'assistant-1',
      delta: 'Leading output before the question ',
    },
  })
  h.release()
  await pending

  assert.equal(h.sent.length, 1)
  const finalText = await decryptedText(h.sent, 0, bot)
  assert.match(finalText, /Leading output before the question/)
})

test('streamed output is buffered when progressive mail is disabled', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net')
  const root = await mkdtemp(path.join(os.tmpdir(), 'opencode-ac-progress-'))

  const h = harness(contact.fingerprint, root)
  h.cfg.remote.progress = false
  const bridge = await createBridge(h.ctx, h.cfg, {
    identity: bot, sender: h.sender, log: () => {},
  })

  const pending = bridge.process(contactMail(contact))
  await waitFor(h.waitCalled)
  // The assistant message never commits because a question ends the run.
  h.setMessages([
    { id: 'user-message', type: 'user', content: [{ type: 'text', text: 'go' }] },
  ])
  await bridge.processEvent({
    type: 'session.text.delta',
    data: {
      sessionID: h.session.id,
      assistantMessageID: 'assistant-1',
      delta: 'Buffered even without progress mail ',
    },
  })
  h.release()
  await pending

  assert.equal(h.sent.length, 1, 'only the final mail is sent')
  const headers = parseRawHeaders(h.sent[0].raw)
  assert.equal(headers.get('x-opencode-notice'), undefined)
  assert.match(await decryptedText(h.sent, 0, bot), /Buffered even without progress mail/)
})

test('a committed full reply is mailed in one piece when progressive mail is disabled', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net')
  const root = await mkdtemp(path.join(os.tmpdir(), 'opencode-ac-progress-'))

  const h = harness(contact.fingerprint, root)
  h.cfg.remote.progress = false
  const bridge = await createBridge(h.ctx, h.cfg, {
    identity: bot, sender: h.sender, log: () => {},
  })

  const pending = bridge.process(contactMail(contact))
  await waitFor(h.waitCalled)
  h.setMessages([
    { id: 'user-message', type: 'user', content: [{ type: 'text', text: 'go' }] },
    { id: 'assistant-1', type: 'assistant', content: [{ type: 'text', text: 'Full committed answer' }] },
  ])
  h.release()
  await pending

  assert.equal(h.sent.length, 1, 'one final mail, no progress mail')
  assert.equal(parseRawHeaders(h.sent[0].raw).get('x-opencode-notice'), undefined)
  assert.match(await decryptedText(h.sent, 0, bot), /Full committed answer/)
})

test('a fully mailed progress answer still gets one short completion mail', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net')
  const root = await mkdtemp(path.join(os.tmpdir(), 'opencode-ac-progress-'))

  const h = harness(contact.fingerprint, root)
  const bridge = await createBridge(h.ctx, h.cfg, {
    identity: bot, sender: h.sender, log: () => {},
  })

  const pending = bridge.process(contactMail(contact))
  await waitFor(h.waitCalled)
  h.setMessages([
    { id: 'user-message', type: 'user', content: [{ type: 'text', text: 'go' }] },
    { id: 'assistant-1', type: 'assistant', content: [{ type: 'text', text: 'All done' }] },
  ])
  await bridge.processEvent({
    type: 'session.text.delta',
    data: { sessionID: h.session.id, assistantMessageID: 'assistant-1', delta: 'All done' },
  })
  h.release()
  await pending

  assert.equal(h.sent.length, 2)
  const finalText = await decryptedText(h.sent, 1, bot)
  assert.match(finalText, /Completed in session session-1/)
  assert.doesNotMatch(finalText, /All done/)
})

test('session files outside the project are not attached', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net')
  const root = await mkdtemp(path.join(os.tmpdir(), 'opencode-ac-progress-'))
  const outside = path.join(os.tmpdir(), `opencode-ac-outside-${Date.now()}.txt`)
  await writeFile(outside, 'secret')

  const h = harness(contact.fingerprint, root)
  const bridge = await createBridge(h.ctx, h.cfg, {
    identity: bot, sender: h.sender, log: () => {},
  })

  const pending = bridge.process(contactMail(contact))
  await waitFor(h.waitCalled)

  h.setMessages([
    { id: 'user-message', type: 'user', content: [{ type: 'text', text: 'build' }] },
    {
      id: 'assistant-1',
      type: 'assistant',
      content: [
        { type: 'text', text: 'done' },
        { type: 'file', mime: 'text/plain', filename: 'outside.txt', source: { type: 'file', path: outside } },
      ],
    },
  ])
  h.release()
  await pending

  assert.equal(h.sent.length, 1)
  const finalText = await decryptedText(h.sent, 0, bot)
  const finalMime = (await decrypted(h.sent, 0, bot)).toString('utf8')
  assert.match(finalText, /done/)
  assert.doesNotMatch(finalMime, /outside\.txt/)
})

test('deltas emitted while prompt() is still pending are included in the answer', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net')
  const root = await mkdtemp(path.join(os.tmpdir(), 'opencode-ac-progress-'))

  const h = harness(contact.fingerprint, root)
  let signalPrompt
  const promptCalled = new Promise((resolve) => { signalPrompt = resolve })
  let releasePrompt
  const promptGate = new Promise((resolve) => { releasePrompt = resolve })
  h.ctx.session.prompt = async () => {
    signalPrompt()
    await promptGate
    return { id: 'user-message' }
  }

  const bridge = await createBridge(h.ctx, h.cfg, {
    identity: bot, sender: h.sender, log: () => {},
  })
  const pending = bridge.process(contactMail(contact))
  await waitFor(promptCalled)

  await bridge.processEvent({
    type: 'session.text.delta',
    data: { sessionID: h.session.id, assistantMessageID: 'assistant-1', delta: 'Early text ' },
  })
  releasePrompt()
  await waitFor(h.waitCalled)
  h.setMessages([
    { id: 'user-message', type: 'user', content: [{ type: 'text', text: 'go' }] },
    { id: 'assistant-1', type: 'assistant', content: [{ type: 'text', text: 'Early text and final text' }] },
  ])
  h.release()
  await pending

  assert.equal(h.sent.length, 2, 'early delta produced a progress mail and one final mail')
  assert.match(await decryptedText(h.sent, 0, bot), /Early text/)
  const finalText = await decryptedText(h.sent, 1, bot)
  assert.match(finalText, /final text/)
  assert.doesNotMatch(finalText, /Early text/)
})

test('a queued prompt still receives exactly one terminal answer', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net')
  const root = await mkdtemp(path.join(os.tmpdir(), 'opencode-ac-progress-'))

  const h = harness(contact.fingerprint, root)
  h.ctx.session.prompt = async () => ({ id: 'user-message', delivery: 'queue' })
  const bridge = await createBridge(h.ctx, h.cfg, {
    identity: bot, sender: h.sender, log: () => {},
  })

  const pending = bridge.process(contactMail(contact))
  await waitFor(h.waitCalled)
  h.setMessages([
    { id: 'user-message', type: 'user', content: [{ type: 'text', text: 'go' }] },
    { id: 'assistant-1', type: 'assistant', content: [{ type: 'text', text: 'Queued answer' }] },
  ])
  h.release()
  await pending

  const headers = await allInnerHeaders(h.sent, bot)
  assert.equal(h.sent.length, 2, 'one acknowledgement and one terminal answer')
  assert.ok(headers.some((entry) => entry.get('x-opencode-command')), 'queued prompt is acknowledged')
  const terminalIndex = headers.findIndex((entry) => (
    !entry.get('x-opencode-command') && !entry.get('x-opencode-notice')
  ))
  assert.ok(terminalIndex >= 0)
  assert.match(await decryptedText(h.sent, terminalIndex, bot), /Queued answer/)
})

test('stopping mid-run retires the old bridge before it can mail a stale answer', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net')
  const root = await mkdtemp(path.join(os.tmpdir(), 'opencode-ac-progress-'))

  const h = harness(contact.fingerprint, root)
  const bridge = await createBridge(h.ctx, h.cfg, {
    identity: bot, sender: h.sender, log: () => {},
  })
  const pending = bridge.process(contactMail(contact))
  await waitFor(h.waitCalled)

  const before = h.sent.length
  await bridge.stop()
  h.setMessages([
    { id: 'user-message', type: 'user', content: [{ type: 'text', text: 'go' }] },
    { id: 'assistant-1', type: 'assistant', content: [{ type: 'text', text: 'Late answer' }] },
  ])
  h.release()
  await pending

  assert.equal(h.sent.length, before, 'a retired bridge sends no late terminal mail')
  assert.equal((await bridge.getStatus()).running, false)
})

test('tool and reasoning activity never mails progress without assistant text', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net')
  const root = await mkdtemp(path.join(os.tmpdir(), 'opencode-ac-activity-'))

  const h = harness(contact.fingerprint, root)
  const bridge = await createBridge(h.ctx, h.cfg, {
    identity: bot, sender: h.sender, log: () => {},
  })
  const pending = bridge.process(contactMail(contact))
  await waitFor(h.waitCalled)
  h.setMessages([
    { id: 'user-message', type: 'user', content: [{ type: 'text', text: 'build the mockup' }] },
    { id: 'assistant-1', type: 'assistant', content: [{ type: 'text', text: 'Final answer' }] },
  ])

  for (const event of [
    { type: 'session.execution.started', data: { sessionID: h.session.id } },
    { type: 'session.step.started', data: { sessionID: h.session.id } },
    { type: 'session.tool.called', data: { sessionID: h.session.id, name: 'read_file' } },
    { type: 'session.tool.success', data: { sessionID: h.session.id } },
    { type: 'session.step.ended', data: { sessionID: h.session.id } },
    {
      type: 'session.reasoning.delta',
      data: { sessionID: h.session.id, delta: 'PRIVATE_REASONING_TEXT' },
    },
  ]) {
    await bridge.processEvent(event)
  }
  assert.equal(h.sent.length, 0, 'silent activity must not create progress mail')

  await bridge.processEvent({
    type: 'session.text.delta',
    data: {
      sessionID: h.session.id,
      assistantMessageID: 'assistant-1',
      delta: 'Visible answer text',
    },
  })
  assert.equal(h.sent.length, 1, 'real assistant text produces one progress mail')
  assert.equal((await allInnerHeaders(h.sent, bot))[0].get('x-opencode-notice'), 'progress')
  const progressText = await decryptedText(h.sent, 0, bot)
  assert.match(progressText, /Visible answer text/)
  assert.doesNotMatch(progressText, /Running|Thinking|PRIVATE_REASONING_TEXT/)

  await bridge.processEvent({
    type: 'session.reasoning.delta',
    data: { sessionID: h.session.id, delta: 'MORE_PRIVATE_REASONING' },
  })
  assert.equal(h.sent.length, 1, 'later silent activity still sends nothing')

  h.release()
  await pending
  const texts = await Promise.all(h.sent.map((_, index) => decryptedText(h.sent, index, bot)))
  assert.match(texts.at(-1), /Final answer/)
  assert.doesNotMatch(texts.at(-1), /PRIVATE_REASONING_TEXT|MORE_PRIVATE_REASONING/)
})

test('the progressive timer only flushes buffered text and never mails a working status', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net')
  const root = await mkdtemp(path.join(os.tmpdir(), 'opencode-ac-timer-'))

  const h = harness(contact.fingerprint, root)
  h.cfg.remote.progressIntervalMs = 1000
  const bridge = await createBridge(h.ctx, h.cfg, {
    identity: bot, sender: h.sender, log: () => {},
  })
  const pending = bridge.process(contactMail(contact))
  await waitFor(h.waitCalled)
  h.setMessages([
    { id: 'user-message', type: 'user', content: [{ type: 'text', text: 'build' }] },
    { id: 'assistant-1', type: 'assistant', content: [{ type: 'text', text: 'First text more final' }] },
  ])

  await new Promise((resolve) => setTimeout(resolve, 1250))
  assert.equal(h.sent.length, 0, 'silent run sends no activity or working status')

  await bridge.processEvent({
    type: 'session.text.delta',
    data: { sessionID: h.session.id, assistantMessageID: 'assistant-1', delta: 'First text' },
  })
  assert.equal(h.sent.length, 1)
  assert.match(await decryptedText(h.sent, 0, bot), /First text/)
  assert.equal((await allInnerHeaders(h.sent, bot))[0].get('x-opencode-notice'), 'progress')

  // The second delta is inside the throttle window; the timer flushes it once.
  await bridge.processEvent({
    type: 'session.text.delta',
    data: { sessionID: h.session.id, assistantMessageID: 'assistant-1', delta: ' more' },
  })
  assert.equal(h.sent.length, 1, 'throttled text waits for the timer')
  await new Promise((resolve) => setTimeout(resolve, 2100))
  assert.equal(h.sent.length, 2, 'timer flushed buffered assistant text')
  const timerText = await decryptedText(h.sent, 1, bot)
  assert.match(timerText, /more/)
  assert.doesNotMatch(timerText, /Still working/)

  await new Promise((resolve) => setTimeout(resolve, 1250))
  assert.equal(h.sent.length, 2, 'silent interval after the flush sends nothing')

  h.release()
  await pending
  const finalText = await decryptedText(h.sent, h.sent.length - 1, bot)
  assert.match(finalText, /final/)
  assert.doesNotMatch(finalText, /Still working/)
})
