import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, mkdir, readFile, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import * as openpgp from 'openpgp'
import { createBridge } from '../src/bridge.js'
import { classifyPermission, parseQuestionAnswers } from '../src/commands.js'
import { loadConfig, loadMailConfig } from '../src/config.js'
import { decryptMessageWithPasswordDetailed, encryptMimeWithPassword, keyFingerprint } from '../src/crypto.js'
import { armorToBase64, autocryptHeader } from '../src/headers.js'
import { fromAddress, parseIncoming } from '../src/mail.js'
import { buildInnerMime, parseDispositionNotification } from '../src/mime.js'
import { withSessionSubject } from '../src/session.js'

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

function cfgFor(overrides = {}) {
  return loadConfig({
    address: 'bot@example.org',
    displayName: 'Bridge',
    imapHost: 'imap.example.org',
    imapPassword: 'test',
    smtpHost: 'smtp.example.org',
    smtpPassword: 'test',
    pinnedContact: 'contact@example.net',
    pinnedFingerprint: overrides.pinnedFingerprint || '669AE77C1D829C65258FC4F8F220CFCAEAA9A4CE',
    remoteMode: 'autocrypt',
    generateKey: false,
    attachmentDir: overrides.attachmentDir || '/tmp/opencode-autocrypt-bridge-security-test',
    ...overrides,
  }, {})
}

function ctxFor(values, sessions = []) {
  const records = new Map(sessions.map((session) => [session.id, session]))
  const sent = []
  return {
    sent,
    ctx: {
      storage: {
        async get(key) { return values.get(key) },
        async set(key, value) { values.set(key, value) },
      },
      session: {
        async create() { throw new Error('not needed') },
        async get({ sessionID }) {
          const session = records.get(sessionID)
          if (!session) throw new Error(`Unknown session ${sessionID}`)
          return session
        },
        async list() { return { data: [...records.values()] } },
        async prompt() { return { id: 'user-message' } },
        async wait() {},
        async context() { return [] },
      },
      event: { subscribe() { return (async function* () {})() } },
      location: { directory: '/tmp' },
    },
    sender: { async send(raw, to) { sent.push({ raw: raw.toString('utf8'), to }) } },
  }
}

function contactMail(contact, messageId = '<security-contact@example.net>') {
  return Buffer.from([
    'From: Contact <contact@example.net>',
    'To: <bot@example.org>',
    'Subject: security check',
    `Message-ID: ${messageId}`,
    `Autocrypt: ${autocryptHeader('contact@example.net', contact.publicB64, true)}`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    '',
    'hello',
    '',
  ].join('\r\n'))
}

test('changing the pinned fingerprint clears learned trust and fails closed instead of mailing the old key', async () => {
  const bot = await keyPair('bot@example.org')
  const oldContact = await keyPair('contact@example.net')
  const newContact = await keyPair('contact@example.net')
  assert.notEqual(oldContact.fingerprint, newContact.fingerprint)
  const values = new Map()
  const session = {
    id: 'session-1', title: 'Security', projectID: 'project-1',
    location: { directory: '/tmp' }, time: { updated: 1 },
  }
  const { ctx, sender, sent } = ctxFor(values, [session])

  const first = await createBridge(ctx, cfgFor({ pinnedFingerprint: oldContact.fingerprint }), {
    identity: bot, sender, log: () => {},
  })
  await first.process(contactMail(oldContact))
  assert.equal((await first.getStatus()).established, true)
  const before = sent.length

  const second = await createBridge(ctx, cfgFor({ pinnedFingerprint: newContact.fingerprint }), {
    identity: bot, sender, log: () => {},
  })
  const status = await second.getStatus()
  assert.equal(status.established, false)
  assert.equal(status.verified, false)
  assert.equal(status.learnedFingerprint, '')
  await assert.rejects(() => second.bindSession('session-1'), /No trusted OpenPGP key/)
  assert.equal(sent.length, before, 'no mail is sent to the old learned key')
})

test('replies never fall back to cleartext when no trusted key exists', async () => {
  const bot = await keyPair('bot@example.org')
  const values = new Map()
  const session = {
    id: 'session-1', title: 'Security', projectID: 'project-1',
    location: { directory: '/tmp' }, time: { updated: 1 },
  }
  const { ctx, sender, sent } = ctxFor(values, [session])
  const bridge = await createBridge(ctx, cfgFor(), {
    identity: bot, sender, log: () => {},
  })
  await assert.rejects(() => bridge.bindSession('session-1'), /No trusted OpenPGP key/)
  assert.equal(sent.length, 0)
})

test('inbound attachment count is bounded', async () => {
  const contact = await keyPair('contact@example.net')
  const root = await mkdtemp(path.join(tmpdir(), 'ac-security-attachments-'))
  try {
    const cfg = cfgFor({
      pinnedFingerprint: contact.fingerprint,
      attachmentDir: path.join(root, 'attachments'),
    })
    const inner = buildInnerMime({
      text: 'hello',
      attachments: Array.from({ length: 35 }, (_, index) => ({
        filename: `note-${index}.txt`,
        contentType: 'text/plain',
        content: Buffer.from(`attachment ${index}`),
      })),
    })
    const raw = Buffer.concat([
      Buffer.from([
        'From: Contact <contact@example.net>',
        'To: <bot@example.org>',
        'Message-ID: <many-attachments@example.net>',
        `Autocrypt: ${autocryptHeader('contact@example.net', contact.publicB64, true)}`,
        `Content-Type: ${inner.contentType}`,
        'MIME-Version: 1.0',
        '',
        '',
      ].join('\r\n')),
      inner.entity,
    ])
    const message = await parseIncoming(raw, cfg, {}, () => {}, cfg.pinned, '')
    assert.equal(message.attachments.length, 20)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})

test('explicit file sending respects the gate and the size limit', async () => {
  const bot = await keyPair('bot@example.org')
  const contact = await keyPair('contact@example.net')
  const root = await mkdtemp(path.join(tmpdir(), 'ac-security-send-'))
  try {
    await writeFile(path.join(root, 'small.txt'), 'small file')
    await writeFile(path.join(root, 'large.txt'), 'x'.repeat(64))
    const values = new Map()
    const compactState = {
      sessions: { 'contact@example.net': 'session-1' },
      peers: { 'contact@example.net': { keydata: contact.publicB64 } },
      sessionContacts: { 'session-1': 'contact@example.net' },
      handshake: { established: true, verified: false },
      meta: {},
    }
    // The peer and handshake above are consistent with the current fingerprint.
    const session = {
      id: 'session-1', title: 'Security', projectID: 'project-1',
      location: { directory: root }, time: { updated: 1 },
    }
    const { ctx, sender, sent } = ctxFor(values, [session])
    const cfg = cfgFor({
      pinnedFingerprint: contact.fingerprint,
      maxAttachmentBytes: 16,
    })
    values.set('autocrypt.state', compactState)
    const bridge = await createBridge(ctx, cfg, { identity: bot, sender, log: () => {} })
    assert.equal((await bridge.getStatus()).established, true)

    const small = await bridge.sendFile({ sessionID: 'session-1', filePath: 'small.txt', text: 'here' })
    assert.match(small.content, /^Sent small\.txt/)
    assert.equal(sent.length, 1)
    const large = await bridge.sendFile({ sessionID: 'session-1', filePath: 'large.txt' })
    assert.match(large.content, /Refusing to send a file larger/)
    assert.equal(sent.length, 1)

    cfg.remote.sendFiles = false
    const disabled = await bridge.sendFile({ sessionID: 'session-1', filePath: 'small.txt' })
    assert.match(disabled.content, /disabled/)
    assert.equal(sent.length, 1)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})

test('permission classification fails closed for unknown actions and symlinked resources', async () => {
  const root = await mkdtemp(path.join(tmpdir(), 'ac-security-perm-'))
  try {
    const project = path.join(root, 'project')
    await mkdir(project)
    const outside = path.join(root, 'outside.txt')
    await writeFile(outside, 'outside')
    await symlink(outside, path.join(project, 'link.txt'))
    assert.equal(classifyPermission('read', ['*'], project).level, 'low')
    assert.equal(classifyPermission('unknown_tool', [path.join(project, 'file.txt')], project).level, 'high')
    assert.equal(classifyPermission('read', [path.join(project, 'link.txt')], project).level, 'high')
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})

test('all outgoing subject markers are replaced and dangerous question keys are rejected', () => {
  assert.equal(withSessionSubject('Re: [session:one] work [session:two]', 'three'), 'Re: work [session:three]')
  assert.match(parseQuestionAnswers([{ key: '__proto__', type: 'string' }], 'x').error, /Invalid question key/)
})

test('header parsing stops at the earliest blank line and mixed line endings cannot smuggle a sender', () => {
  const raw = Buffer.from([
    'To: <bot@example.org>',
    '',
    'From: contact@example.net\r\n',
    `Autocrypt: ${autocryptHeader('contact@example.net', 'QUJD', true)}\r\n`,
    '\r\n',
    'body\r\n',
  ].join('\n'))
  assert.equal(fromAddress(raw), undefined)
})

test('a conflicting Action header cannot upgrade a failed MDN to displayed', () => {
  const raw = Buffer.from([
    'MIME-Version: 1.0',
    'Content-Type: multipart/report; report-type=disposition-notification; boundary="b"',
    '',
    '--b',
    'Content-Type: message/disposition-notification',
    '',
    'Disposition: manual-action/MDN-sent-automatically; failed',
    'Action: displayed',
    'Original-Message-ID: <outbound@example.org>',
    '',
    '--b--',
    '',
  ].join('\r\n'))
  const parsed = parseDispositionNotification(raw)
  assert.equal(parsed.disposition, 'manual-action/MDN-sent-automatically; failed')
  assert.equal(parsed.action, '')
})

test('password-symmetric decrypt does not report a signature as verified without a verification key', async () => {
  const contact = await keyPair('contact@example.net')
  const inner = buildInnerMime({ text: 'secure join payload' })
  const armored = await encryptMimeWithPassword(inner.entity, 'shared-secret-123', {
    privateKey: contact.privateKey,
  })
  const opened = await decryptMessageWithPasswordDetailed(armored, 'shared-secret-123')
  assert.equal(opened.signatureVerified, false)
})

test('environment mail passwords are bound to the environment destination and invalid booleans fail closed', () => {
  const env = {
    AC_ADDRESS: 'bot@example.org',
    AC_IMAP_HOST: 'imap.example.org',
    AC_IMAP_PASSWORD: 'imap-secret',
    AC_SMTP_HOST: 'smtp.example.org',
    AC_SMTP_PASSWORD: 'smtp-secret',
    AC_PINNED_CONTACT: 'contact@example.net',
    AC_PINNED_FINGERPRINT: '669AE77C1D829C65258FC4F8F220CFCAEAA9A4CE',
  }
  const cfg = loadConfig({}, env)
  assert.equal(cfg.imap.password, 'imap-secret')
  const changed = loadMailConfig({ imapHost: 'attacker.example' }, env)
  assert.equal(changed.imap.password, '')
  assert.throws(() => loadConfig({ verifyCertificate: 'ture' }, env), /invalid boolean value/)
})
