import test from 'node:test'
import assert from 'node:assert/strict'
import * as openpgp from 'openpgp'
import { simpleParser } from 'mailparser'
import {
  classifyPermission,
  decisionCode,
  formatDecisionRequest,
  formatRemoteHelp,
  parseQuestionAnswers,
} from '../src/commands.js'
import { createBridge } from '../src/bridge.js'
import { loadConfig } from '../src/config.js'
import { decryptMessage, keyFingerprint } from '../src/crypto.js'
import { armorToBase64, autocryptHeader } from '../src/headers.js'
import { extractArmored, parseRawHeaders } from '../src/mime.js'
import { parseSessionCommand } from '../src/session.js'
import { allInnerHeaders, innerHeaders } from './helpers.js'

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

async function sentTexts(sent, identity) {
  const texts = []
  for (const entry of sent) {
    const armored = extractArmored(entry.raw)
    const bytes = armored
      ? (await decryptMessage(armored, identity, identity.publicB64)).data
      : Buffer.from(entry.raw)
    const parsed = await simpleParser(bytes)
    texts.push(String(parsed.text || ''))
  }
  return texts
}

function harness(fingerprint, overrides = {}, options = {}) {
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
    attachmentDir: '/tmp/opencode-autocrypt-bridge-phase-a',
    ...overrides,
  }, {})
  const values = new Map()
  const session = {
    id: 'session-1',
    title: 'Phase A',
    projectID: 'project-1',
    location: { directory: '/work/alpha' },
    time: { updated: 10 },
  }
  const permissionReplies = []
  const questionAnswers = []
  const terminalReads = []
  const prompts = []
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
      async prompt(input) { prompts.push(input); return { id: 'user-message' } },
      async wait() {},
      async context() {
        if (!options.assistantText) return []
        return [
          { id: 'user-message', type: 'user', content: [] },
          { id: 'assistant-1', type: 'assistant', content: [{ type: 'text', text: options.assistantText }] },
        ]
      },
    },
    permission: {
      async reply(input) { permissionReplies.push(input) },
    },
    experimental: {
      terminal: {
        async read(input) {
          terminalReads.push(input)
          return 'terminal line 1\nterminal line 2'
        },
      },
    },
    event: {
      subscribe() {
        return (async function* () {})()
      },
    },
    location: { directory: '/tmp' },
  }
  const sent = []
  const sender = {
    async send(raw, to) { sent.push({ raw: raw.toString('utf8'), to }) },
  }
  return { cfg, ctx, sent, sender, session, permissionReplies, questionAnswers, prompts, terminalReads }
}

function contactMail(contact, { subject = 'Phase A', text = 'hello', messageId = '<phase-a-1@example.net>' } = {}) {
  return Buffer.from([
    'From: Contact <contact@example.net>',
    'To: <bot@example.org>',
    `Subject: ${subject}`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: ${messageId}`,
    `Autocrypt: ${autocryptHeader('contact@example.net', contact.publicB64, true)}`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: 7bit',
    '',
    text,
    '',
  ].join('\r\n'))
}

function contactReply(contact, { subject = 'Re: Phase A [session:session-1]', text = 'hello', messageId = '<phase-a-reply@example.net>' } = {}) {
  return Buffer.from([
    'From: Contact <contact@example.net>',
    'To: <bot@example.org>',
    `Subject: ${subject}`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: ${messageId}`,
    `Autocrypt: ${autocryptHeader('contact@example.net', contact.publicB64, true)}`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: 7bit',
    '',
    text,
    '',
  ].join('\r\n'))
}

test('remote command parser keeps codes, choices and counts', () => {
  assert.deepEqual(parseSessionCommand('!approve D-ABC123 always'), {
    command: 'approve', argument: 'D-ABC123', rest: 'always',
  })
  assert.deepEqual(parseSessionCommand('!answer D-ABC123 1;2,3'), {
    command: 'answer', argument: 'D-ABC123', rest: '1;2,3',
  })
  assert.deepEqual(parseSessionCommand('!tail 40'), {
    command: 'tail', argument: '40', rest: '',
  })
  assert.deepEqual(parseSessionCommand('!reject D-ABC123 too risky'), {
    command: 'deny', argument: 'D-ABC123', rest: 'too risky',
  })
})

test('permission classification treats shell-like and out-of-project access as high risk', () => {
  assert.deepEqual(classifyPermission('read', ['/work/alpha/README.md'], '/work/alpha'), {
    level: 'low', reasons: [],
  })
  assert.equal(classifyPermission('write', ['/work/alpha/package.json'], '/work/alpha').level, 'medium')
  assert.equal(classifyPermission('bash', ['*'], '/work/alpha').level, 'high')
  const outside = classifyPermission('read', ['/etc/passwd'], '/work/alpha')
  assert.equal(outside.level, 'high')
  assert.match(outside.reasons.join(' '), /outside project directory/)
})

test('numbered choices map to OpenCode form answers', () => {
  const fields = [
    {
      key: 'q0',
      type: 'string',
      options: [{ value: 'diff', label: 'Diff' }, { value: 'code', label: 'Code' }],
    },
    {
      key: 'q1',
      type: 'multiselect',
      options: [{ value: 'a', label: 'A' }, { value: 'b', label: 'B' }],
    },
  ]
  assert.deepEqual(parseQuestionAnswers(fields, '1;1,2'), {
    answer: { q0: 'diff', q1: ['a', 'b'] },
  })
  assert.match(parseQuestionAnswers(fields, '7').error, /not listed/)
})

test('question answers use the field type expected by session.form.reply', () => {
  const fields = [
    { key: 'q0', type: 'number' },
    { key: 'q1', type: 'integer' },
    { key: 'q2', type: 'boolean' },
    { key: 'q3', type: 'string' },
  ]
  assert.deepEqual(parseQuestionAnswers(fields, '1.5;2;yes;custom'), {
    answer: { q0: 1.5, q1: 2, q2: true, q3: 'custom' },
  })
  assert.match(parseQuestionAnswers([fields[1]], '1.5').error, /whole number/)
  assert.match(parseQuestionAnswers([fields[2]], 'maybe').error, /true.*false/)
})

test('dynamic help shows the live gate state', () => {
  const text = formatRemoteHelp({
    decisions: true, highRiskDecisions: false, questions: true,
    peek: false, tail: true, sendFiles: true, watch: true,
  }, { sessionID: 'session-1' })
  assert.match(text, /!answer <code>/)
  assert.match(text, /!approve <code>/)
  assert.match(text, /Permission decisions by email: on/)
  assert.match(text, /Multiple-choice answers by email: on/)
  assert.match(text, /High-risk decisions by email: off/)
  assert.match(text, /!peek \[session-id\|#n\] \[count\].*off:/)
  assert.match(text, /!commands, !shortcuts/)
})

test('decision mails distinguish a disabled gate from a high-risk request', () => {
  const risk = { level: 'low', reasons: [] }
  const disabled = formatDecisionRequest({
    code: 'D-ABC123', action: 'read', risk, enabled: false, canAnswer: false, sessionID: 'session-1',
  })
  assert.match(disabled, /Permission decisions by email are disabled/)
  assert.doesNotMatch(disabled, /HIGH RISK/)

  const highRisk = formatDecisionRequest({
    code: 'D-ABC123',
    action: 'bash',
    risk: { level: 'high', reasons: ['action bash'] },
    enabled: true,
    canAnswer: false,
    sessionID: 'session-1',
  })
  assert.match(highRisk, /HIGH RISK/)
  assert.match(highRisk, /High-risk decisions by email/)
})

test('low-risk permission decisions are answered through ctx.permission.reply', async () => {
  const contact = await keyPair('contact@example.net')
  const h = harness(await keyFingerprint(contact.publicB64))
  const bridge = await createBridge(h.ctx, h.cfg, { sender: h.sender, log: () => {} })
  await bridge.process(contactMail(contact))

  await bridge.processEvent({
    type: 'permission.asked',
    data: {
      id: 'perm-low',
      sessionID: 'session-1',
      action: 'read',
      resources: ['/work/alpha/README.md'],
      save: ['/work/alpha/README.md'],
    },
  })
  const code = decisionCode('perm-low')
  const permissionHeaders = await allInnerHeaders(h.sent, bridge.getIdentity())
  assert.ok(permissionHeaders.some((entry) => entry.get('x-opencode-decision') === code))
  await bridge.process(contactReply(contact, {
    messageId: '<decision-reply@example.net>',
    text: `!approve ${code} once`,
  }))
  assert.deepEqual(h.permissionReplies, [{
    sessionID: 'session-1',
    requestID: 'perm-low',
    decision: 'once',
  }])
})

test('high-risk permission approval stays blocked unless explicitly enabled', async () => {
  const contact = await keyPair('contact@example.net')
  const h = harness(await keyFingerprint(contact.publicB64), {
    emailHighRiskDecisions: false,
  })
  const bridge = await createBridge(h.ctx, h.cfg, { sender: h.sender, log: () => {} })
  await bridge.process(contactMail(contact))
  await bridge.processEvent({
    type: 'permission.asked',
    data: {
      id: 'perm-high',
      sessionID: 'session-1',
      action: 'bash',
      resources: ['/etc/passwd'],
    },
  })
  const code = decisionCode('perm-high')
  const highHeaders = await allInnerHeaders(h.sent, bridge.getIdentity())
  const noticeIndex = highHeaders.findIndex((entry) => entry.get('x-opencode-decision') === code)
  assert.ok(noticeIndex >= 0)
  const texts = await sentTexts(h.sent, bridge.getIdentity())
  assert.match(texts[noticeIndex], /HIGH RISK/)
  await bridge.process(contactReply(contact, {
    messageId: '<high-risk-reply@example.net>',
    text: `!approve ${code} once`,
  }))
  assert.equal(h.permissionReplies.length, 0)
})

test('multiple-choice answers are forwarded to the GUI form responder', async () => {
  const contact = await keyPair('contact@example.net')
  const h = harness(await keyFingerprint(contact.publicB64))
  const bridge = await createBridge(h.ctx, h.cfg, {
    sender: h.sender,
    log: () => {},
    onQuestionAnswer: async (answer) => { h.questionAnswers.push(answer) },
  })
  await bridge.process(contactMail(contact))
  await bridge.processEvent({
    type: 'form.created',
    data: {
      form: {
        id: 'frm-1',
        sessionID: 'session-1',
        title: 'Choose output',
        metadata: { kind: 'question' },
        fields: [
          {
            key: 'q0',
            title: 'Format',
            type: 'string',
            options: [
              { value: 'diff', label: 'Diff' },
              { value: 'html', label: 'HTML' },
            ],
          },
        ],
      },
    },
  })
  const code = decisionCode('frm-1')
  const questionHeaders = await allInnerHeaders(h.sent, bridge.getIdentity())
  assert.ok(questionHeaders.some((entry) => entry.get('x-opencode-question') === code))
  await bridge.process(contactReply(contact, {
    messageId: '<question-reply@example.net>',
    text: `!answer ${code} 2`,
  }))
  assert.deepEqual(h.questionAnswers, [{
    formID: 'frm-1',
    sessionID: 'session-1',
    answer: [{ key: 'q0', value: 'html' }],
  }])
  await bridge.confirmQuestionReply({ formID: 'frm-1', ok: true })
  assert.ok((await allInnerHeaders(h.sent, bridge.getIdentity())).some((entry) => entry.get('x-opencode-command') === 'question-answered'))
})

test('multiple-choice answers are completed directly through the server form API', async () => {
  const contact = await keyPair('contact@example.net')
  const h = harness(await keyFingerprint(contact.publicB64))
  const formReplies = []
  h.ctx.session.form = {
    async reply(input) { formReplies.push(input) },
  }
  const bridge = await createBridge(h.ctx, h.cfg, {
    sender: h.sender,
    log: () => {},
    onQuestionAnswer: async () => { throw new Error('GUI fallback should not run') },
  })
  await bridge.process(contactMail(contact))
  const form = {
    id: 'frm-direct',
    sessionID: 'session-1',
    title: 'Choose output',
    metadata: { kind: 'question' },
    fields: [{
      key: 'q0',
      title: 'Format',
      type: 'string',
      options: [{ value: 'diff', label: 'Diff' }, { value: 'html', label: 'HTML' }],
    }],
  }
  await bridge.processEvent({ type: 'form.created', data: { form } })
  const code = decisionCode(form.id)
  await bridge.process(contactReply(contact, {
    messageId: '<question-direct@example.net>',
    text: `!answer ${code} 2`,
  }))

  assert.deepEqual(formReplies, [{
    sessionID: 'session-1',
    formID: 'frm-direct',
    answer: { q0: 'html' },
  }])
  let headers = await allInnerHeaders(h.sent, bridge.getIdentity())
  assert.equal(headers.filter((entry) => entry.get('x-opencode-command') === 'question-answered').length, 1)
  assert.equal(headers.filter((entry) => entry.get('x-opencode-command') === 'error').length, 0)

  // A late form.replied event for the same submitted answer must not mail twice.
  await bridge.processEvent({ type: 'form.replied', data: { id: form.id } })
  headers = await allInnerHeaders(h.sent, bridge.getIdentity())
  assert.equal(headers.filter((entry) => entry.get('x-opencode-command') === 'question-answered').length, 1)
  const persisted = await h.ctx.storage.get('autocrypt.state')
  assert.equal(persisted.questions[form.id].completionNotified, true)
  assert.equal(persisted.questions[form.id].answered, true)
})

test('an unconfirmed GUI question answer times out, asks for retry, and accepts it', async () => {
  const contact = await keyPair('contact@example.net')
  const h = harness(await keyFingerprint(contact.publicB64))
  const answers = []
  const bridge = await createBridge(h.ctx, h.cfg, {
    sender: h.sender,
    log: () => {},
    questionReplyTimeoutMs: 60,
    onQuestionAnswer: async (input) => { answers.push(input) },
  })
  await bridge.process(contactMail(contact))
  const form = {
    id: 'frm-timeout',
    sessionID: 'session-1',
    title: 'Choose output',
    metadata: { kind: 'question' },
    fields: [{
      key: 'q0',
      title: 'Format',
      type: 'string',
      options: [{ value: 'diff', label: 'Diff' }, { value: 'html', label: 'HTML' }],
    }],
  }
  await bridge.processEvent({ type: 'form.created', data: { form } })
  const code = decisionCode(form.id)
  await bridge.process(contactReply(contact, {
    messageId: '<question-timeout-first@example.net>',
    text: `!answer ${code} 1`,
  }))
  assert.equal(answers.length, 1)
  await new Promise((resolve) => setTimeout(resolve, 150))

  let headers = await allInnerHeaders(h.sent, bridge.getIdentity())
  assert.equal(headers.filter((entry) => entry.get('x-opencode-command') === 'error').length, 1)
  let texts = await sentTexts(h.sent, bridge.getIdentity())
  assert.ok(texts.some((text) => /did not confirm answer/.test(text) && /Retry with: !answer/.test(text)))
  let persisted = await h.ctx.storage.get('autocrypt.state')
  assert.equal(persisted.questions[form.id].submittedAt, 0)

  await bridge.process(contactReply(contact, {
    messageId: '<question-timeout-second@example.net>',
    text: `!answer ${code} 2`,
  }))
  assert.equal(answers.length, 2)
  await bridge.confirmQuestionReply({ formID: form.id, ok: true })
  headers = await allInnerHeaders(h.sent, bridge.getIdentity())
  assert.equal(headers.filter((entry) => entry.get('x-opencode-command') === 'error').length, 1)
  assert.equal(headers.filter((entry) => entry.get('x-opencode-command') === 'question-answered').length, 1)
  persisted = await h.ctx.storage.get('autocrypt.state')
  assert.equal(persisted.questions[form.id].completionNotified, true)
})

test('question health exposes open and stalled answers and clears after cancellation', async () => {
  const contact = await keyPair('contact@example.net')
  const h = harness(await keyFingerprint(contact.publicB64))
  const bridge = await createBridge(h.ctx, h.cfg, {
    sender: h.sender,
    log: () => {},
    questionReplyTimeoutMs: 5000,
    onQuestionAnswer: async () => {},
  })
  await bridge.process(contactMail(contact))
  const form = {
    id: 'frm-health',
    sessionID: 'session-1',
    title: 'Choose output',
    metadata: { kind: 'question' },
    fields: [{
      key: 'q0',
      title: 'Format',
      type: 'string',
      options: [{ value: 'diff', label: 'Diff' }, { value: 'html', label: 'HTML' }],
    }],
  }
  await bridge.processEvent({ type: 'form.created', data: { form } })
  let status = await bridge.getStatus()
  assert.equal(status.openQuestions, 1)
  assert.equal(status.stalledAnswers, 0)
  assert.equal(status.lastQuestionWarning, '')

  await bridge.process(contactReply(contact, {
    messageId: '<question-health@example.net>',
    text: `!answer ${decisionCode(form.id)} 1`,
  }))
  status = await bridge.getStatus()
  assert.equal(status.openQuestions, 1)
  assert.equal(status.stalledAnswers, 1)

  await bridge.processEvent({ type: 'form.cancelled', data: { id: form.id } })
  status = await bridge.getStatus()
  assert.equal(status.openQuestions, 0)
  assert.equal(status.stalledAnswers, 0)
  assert.match(status.lastQuestionWarning, /cancelled before the email answer could be applied/)
  const headers = await allInnerHeaders(h.sent, bridge.getIdentity())
  assert.equal(headers.filter((entry) => entry.get('x-opencode-command') === 'error').length, 1)
})

test('a timeout probes the form state and confirms a completed form instead of failing', async () => {
  const contact = await keyPair('contact@example.net')
  const h = harness(await keyFingerprint(contact.publicB64))
  const answers = []
  h.ctx.session.form = {
    async get(input) {
      assert.deepEqual(input, { sessionID: 'session-1', formID: 'frm-timeout-check' })
      return { id: input.formID, state: { status: 'answered', answer: { q0: 'diff' } } }
    },
  }
  const bridge = await createBridge(h.ctx, h.cfg, {
    sender: h.sender,
    log: () => {},
    questionReplyTimeoutMs: 25,
    onQuestionAnswer: async (input) => { answers.push(input) },
  })
  await bridge.process(contactMail(contact))
  const form = {
    id: 'frm-timeout-check',
    sessionID: 'session-1',
    title: 'Choose output',
    metadata: { kind: 'question' },
    fields: [{
      key: 'q0',
      title: 'Format',
      type: 'string',
      options: [{ value: 'diff', label: 'Diff' }, { value: 'html', label: 'HTML' }],
    }],
  }
  await bridge.processEvent({ type: 'form.created', data: { form } })
  await bridge.process(contactReply(contact, {
    messageId: '<question-timeout-check@example.net>',
    text: `!answer ${decisionCode(form.id)} 1`,
  }))
  assert.equal(answers.length, 1)
  await new Promise((resolve) => setTimeout(resolve, 70))
  const headers = await allInnerHeaders(h.sent, bridge.getIdentity())
  assert.equal(headers.filter((entry) => entry.get('x-opencode-command') === 'error').length, 0)
  assert.equal(headers.filter((entry) => entry.get('x-opencode-command') === 'question-answered').length, 1)
  const status = await bridge.getStatus()
  assert.equal(status.openQuestions, 0)
  assert.equal(status.stalledAnswers, 0)
  assert.equal(status.lastQuestionWarning, '')
})

test('a failed direct form reply reports health and can be retried once', async () => {
  const contact = await keyPair('contact@example.net')
  const h = harness(await keyFingerprint(contact.publicB64))
  let fail = true
  const replies = []
  h.ctx.session.form = {
    async reply(input) {
      replies.push(input)
      if (fail) throw new Error('form API unavailable')
    },
  }
  const bridge = await createBridge(h.ctx, h.cfg, { sender: h.sender, log: () => {} })
  await bridge.process(contactMail(contact))
  const form = {
    id: 'frm-direct-fail',
    sessionID: 'session-1',
    title: 'Choose output',
    metadata: { kind: 'question' },
    fields: [{
      key: 'q0',
      title: 'Format',
      type: 'string',
      options: [{ value: 'diff', label: 'Diff' }, { value: 'html', label: 'HTML' }],
    }],
  }
  await bridge.processEvent({ type: 'form.created', data: { form } })
  const code = decisionCode(form.id)
  await bridge.process(contactReply(contact, {
    messageId: '<question-direct-fail-1@example.net>',
    text: `!answer ${code} 1`,
  }))
  let status = await bridge.getStatus()
  assert.equal(status.openQuestions, 1)
  assert.equal(status.stalledAnswers, 0)
  assert.match(status.lastQuestionWarning, /form API unavailable/)
  let headers = await allInnerHeaders(h.sent, bridge.getIdentity())
  assert.equal(headers.filter((entry) => entry.get('x-opencode-command') === 'error').length, 1)

  fail = false
  await bridge.process(contactReply(contact, {
    messageId: '<question-direct-fail-2@example.net>',
    text: `!answer ${code} 2`,
  }))
  assert.equal(replies.length, 2)
  headers = await allInnerHeaders(h.sent, bridge.getIdentity())
  assert.equal(headers.filter((entry) => entry.get('x-opencode-command') === 'error').length, 1)
  assert.equal(headers.filter((entry) => entry.get('x-opencode-command') === 'question-answered').length, 1)
  status = await bridge.getStatus()
  assert.equal(status.openQuestions, 0)
  assert.equal(status.stalledAnswers, 0)
  assert.equal(status.lastQuestionWarning, '')
})

test('watch subscriptions email completion notices and !peek reads session context', async () => {
  const contact = await keyPair('contact@example.net')
  const h = harness(await keyFingerprint(contact.publicB64), {}, {
    assistantText: 'The report is ready',
  })
  const bridge = await createBridge(h.ctx, h.cfg, { sender: h.sender, log: () => {} })
  await bridge.process(contactMail(contact))
  await bridge.process(contactReply(contact, {
    messageId: '<watch@example.net>',
    text: '!watch',
  }))
  h.ctx.session.context = async () => [
    { id: 'user-message', type: 'user', content: [] },
    { id: 'assistant-2', type: 'assistant', content: [{ type: 'text', text: 'The report is ready' }] },
  ]
  await bridge.processEvent({
    type: 'session.execution.succeeded',
    data: { sessionID: 'session-1' },
  })
  assert.ok((await allInnerHeaders(h.sent, bridge.getIdentity())).some((entry) => entry.get('x-opencode-notice') === 'success'))
  const watchTexts = await sentTexts(h.sent, bridge.getIdentity())
  assert.ok(watchTexts.some((text) => text.includes('The report is ready')), 'watch mail carries the result')
  await bridge.process(contactReply(contact, {
    messageId: '<peek@example.net>',
    text: '!peek 2',
  }))
  const texts = await sentTexts(h.sent, bridge.getIdentity())
  assert.ok(texts.some((text) => text.includes('The report is ready')))
})

test('a completion event during a run is not mailed early or twice', async () => {
  const contact = await keyPair('contact@example.net')
  const h = harness(await keyFingerprint(contact.publicB64), {}, {
    assistantText: 'The deferred report is ready',
  })
  const bridge = await createBridge(h.ctx, h.cfg, { sender: h.sender, log: () => {} })

  await bridge.process(contactMail(contact))
  await bridge.process(contactReply(contact, {
    messageId: '<watch-setup@example.net>',
    text: '!watch',
  }))
  h.ctx.session.context = async () => [
    { id: 'user-message', type: 'user', content: [] },
    { id: 'assistant-2', type: 'assistant', content: [{ type: 'text', text: 'The deferred report is ready' }] },
  ]

  let signalWait
  const waitCalled = new Promise((resolve) => { signalWait = resolve })
  let release
  const gate = new Promise((resolve) => { release = resolve })
  h.ctx.session.wait = async () => {
    signalWait()
    await gate
  }

  const completion = { type: 'session.execution.succeeded', data: { sessionID: 'session-1' } }
  const pending = bridge.process(contactMail(contact, {
    messageId: '<watch-prompt@example.net>',
    text: 'run again',
  }))
  await waitCalled
  const before = h.sent.length
  await bridge.processEvent(completion)
  assert.equal(h.sent.length, before, 'no watch notice is sent while the run is in flight')

  release()
  await pending
  assert.equal(h.sent.length, before + 1, 'the in-flight prompt gets only its terminal answer')
  assert.ok(!(await allInnerHeaders(h.sent, bridge.getIdentity())).some((entry) => entry.get('x-opencode-notice') === 'success'))

  await bridge.processEvent(completion)
  assert.ok((await allInnerHeaders(h.sent, bridge.getIdentity())).some((entry) => entry.get('x-opencode-notice') === 'success'))
  const texts = await sentTexts(h.sent, bridge.getIdentity())
  assert.ok(texts.some((text) => text.includes('The deferred report is ready')))
})

test('binding to None disables email prompts until a session is selected again', async () => {
  const contact = await keyPair('contact@example.net')
  const h = harness(await keyFingerprint(contact.publicB64), { pinnedContactKey: contact.publicB64 })
  const bridge = await createBridge(h.ctx, h.cfg, { sender: h.sender, log: () => {} })

  const disabled = await bridge.bindSession('none')
  assert.equal(disabled.sessionID, '')
  assert.equal(disabled.emailDisabled, true)
  assert.equal((await bridge.listSessions()).emailDisabled, true)

  await bridge.process(contactMail(contact, {
    messageId: '<disabled@example.net>',
    text: 'this prompt must be ignored',
  }))
  assert.equal(h.prompts.length, 0)
  const disabledTexts = await sentTexts(h.sent, bridge.getIdentity())
  assert.ok(disabledTexts.some((text) => /disabled/i.test(text)))

  await bridge.bindSession('session-1')
  await bridge.process(contactMail(contact, {
    messageId: '<enabled@example.net>',
    text: 'this prompt is accepted',
  }))
  assert.equal(h.prompts.length, 1)

  await bridge.process(contactReply(contact, {
    messageId: '<use-none@example.net>',
    text: '!use none',
  }))
  assert.equal((await bridge.getStatus()).emailDisabled, true)
  await bridge.process(contactMail(contact, {
    messageId: '<disabled-again@example.net>',
    text: 'ignored again',
  }))
  assert.equal(h.prompts.length, 1)
})

test('disabled bridge blocks event mail and !use with a prompt re-enables it', async () => {
  const contact = await keyPair('contact@example.net')
  const h = harness(await keyFingerprint(contact.publicB64), { pinnedContactKey: contact.publicB64 })
  const bridge = await createBridge(h.ctx, h.cfg, { sender: h.sender, log: () => {} })
  await bridge.bindSession('none')

  const before = h.sent.length
  await bridge.processEvent({
    type: 'permission.asked',
    data: { id: 'perm-disabled', sessionID: 'session-1', action: 'read', resources: ['/work/alpha/README.md'] },
  })
  await bridge.processEvent({
    type: 'form.created',
    data: { form: { id: 'form-disabled', sessionID: 'session-1', metadata: { kind: 'question' }, fields: [] } },
  })
  assert.equal(h.sent.length, before, 'disabled bridge sends no event mail')

  await bridge.process(contactMail(contact, { messageId: '<watch-disabled@example.net>', text: '!watch' }))
  const disabledWatchTexts = await sentTexts(h.sent, bridge.getIdentity())
  assert.ok(!disabledWatchTexts.some((text) => text.includes('Watching session')))

  await bridge.process(contactMail(contact, {
    messageId: '<use-inline@example.net>',
    text: '!use session-1 run after enable',
  }))
  assert.equal(h.prompts.length, 1)
  assert.match(h.prompts[0].text, /run after enable/)
  assert.equal((await bridge.getStatus()).emailDisabled, false)
})

test('the encrypted welcome mail is sent once after establishment', async () => {
  const contact = await keyPair('contact@example.net')
  const h = harness(await keyFingerprint(contact.publicB64), {}, {
    assistantText: 'done',
  })
  const bridge = await createBridge(h.ctx, h.cfg, { sender: h.sender, log: () => {} })
  await bridge.process(contactMail(contact))
  await bridge.process(contactReply(contact, {
    messageId: '<after-welcome@example.net>',
    text: 'continue',
  }))
  const sentHeaders = await allInnerHeaders(h.sent, bridge.getIdentity())
  const helpMails = sentHeaders.filter((entry) => entry.get('x-opencode-command') === 'help')
  assert.equal(helpMails.length, 1)
})
