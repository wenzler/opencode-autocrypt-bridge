'use strict'

// Pure helpers shared by the Desktop GUI half. The GUI folder is loaded
// directly by OpenCode Desktop's Psychoscript runtime (no npm build), so this
// file deliberately avoids Node built-ins and server-only modules. Keep the
// mail-test key and setup rules in sync with src/setup.js and src/settings.js.

const spec = (type, fallback = '', extra = {}) => ({ type, fallback, ...extra })

const SETTING_SPECS = {
  address: spec('string'),
  displayName: spec('string'),
  imapHost: spec('string'),
  imapPort: spec('number', 993),
  imapSecurity: spec('string', 'tls', { enum: ['tls', 'starttls', 'plain'] }),
  imapUser: spec('string'),
  imapPassword: spec('string'),
  imapMailbox: spec('string', 'INBOX'),
  smtpHost: spec('string'),
  smtpPort: spec('number', 465),
  smtpSecurity: spec('string', 'tls', { enum: ['tls', 'starttls', 'plain'] }),
  smtpUser: spec('string'),
  smtpPassword: spec('string'),
  pinnedContact: spec('string'),
  pinnedFingerprint: spec('string'),
  pinnedContactKey: spec('string'),
  inviteUrl: spec('string'),
  remoteMode: spec('string', 'securejoin', { enum: ['securejoin', 'autocrypt'] }),
  secureJoinAuth: spec('string'),
  secureJoinName: spec('string'),
  secureJoinVersion: spec('string', '3'),
  secureJoinRelays: spec('string'),
  secureJoinInviteNumber: spec('string'),
  requireEncrypted: spec('boolean', false),
  pollIntervalMs: spec('number', 30_000),
  verifyCertificate: spec('boolean', true),
  deleteAfterRead: spec('boolean', false),
  privateKeyArmored: spec('string'),
  keyPassphrase: spec('string'),
  generateKey: spec('boolean', true),
  preferEncryptMutual: spec('boolean', true),
  emailDecisions: spec('boolean', true),
  emailHighRiskDecisions: spec('boolean', false),
  emailQuestions: spec('boolean', true),
  emailPeek: spec('boolean', true),
  emailTail: spec('boolean', true),
  emailSendFiles: spec('boolean', true),
  emailWatch: spec('boolean', true),
  emailReadReceipts: spec('boolean', true),
  emailProgress: spec('boolean', true),
  emailProgressIntervalMs: spec('number', 20_000),
  debugMode: spec('boolean', false),
}

const SETTING_KEYS = Object.keys(SETTING_SPECS)
const SECRET_KEYS = new Set([
  'imapPassword', 'smtpPassword', 'pinnedContactKey', 'privateKeyArmored', 'keyPassphrase', 'secureJoinAuth',
])
const HOST_KEYS = new Set(['imapHost', 'smtpHost'])
const UI_DEFAULTS = Object.fromEntries(
  Object.entries(SETTING_SPECS)
    .filter(([, value]) => value.fallback !== '')
    .map(([key, value]) => [key, value.fallback]),
)

function normalizeHost(value) {
  let host = String(value ?? '').trim()
  host = host.replace(/^[a-z][a-z\d+.-]*:\/\//i, '')
  host = host.replace(/^.*@/, '')
  host = host.split(/[/?#]/, 1)[0]
  return host.toLowerCase()
}

function positiveInteger(value, fallback) {
  const parsed = Number(value)
  return Number.isFinite(parsed) && parsed > 0 ? Math.floor(parsed) : fallback
}

function normalizeFingerprint(value) {
  const text = String(value || '').trim()
  if (!text) return ''
  const decoded = text.replace(/%23/gi, '#')
  const openpgp = /^OPENPGP4FPR:\s*([^#&]+)/i.exec(decoded)
  let token
  if (openpgp) {
    token = openpgp[1]
  } else {
    const hash = decoded.indexOf('#')
    token = (hash >= 0 ? decoded.slice(hash + 1) : decoded).split('&')[0]
  }
  const hex = token.replace(/[^0-9a-f]/gi, '').toUpperCase()
  if (!/^(?:[0-9A-F]{40}|[0-9A-F]{64})$/.test(hex)) {
    throw new Error('Invalid OpenPGP fingerprint: expected 40 or 64 hex characters')
  }
  return hex
}

function decodeUtf8Bytes(bytes) {
  let out = ''
  let index = 0
  while (index < bytes.length) {
    const first = bytes[index++]
    if (first <= 0x7f) {
      out += String.fromCharCode(first)
      continue
    }
    let needed = 0
    let codepoint = 0
    let minNext = 0x80
    let maxNext = 0xbf
    if (first >= 0xc2 && first <= 0xdf) {
      needed = 1
      codepoint = first & 0x1f
    } else if (first >= 0xe0 && first <= 0xef) {
      needed = 2
      codepoint = first & 0x0f
      if (first === 0xe0) minNext = 0xa0
      else if (first === 0xed) maxNext = 0x9f
    } else if (first >= 0xf0 && first <= 0xf4) {
      needed = 3
      codepoint = first & 0x07
      if (first === 0xf0) minNext = 0x90
      else if (first === 0xf4) maxNext = 0x8f
    } else {
      out += '\uFFFD'
      continue
    }
    let valid = true
    for (let step = 0; step < needed; step++) {
      if (index >= bytes.length) {
        valid = false
        break
      }
      const next = bytes[index]
      const low = step === 0 ? minNext : 0x80
      const high = step === 0 ? maxNext : 0xbf
      if (next < low || next > high) {
        valid = false
        break
      }
      codepoint = (codepoint << 6) | (next & 0x3f)
      index++
    }
    if (!valid) {
      out += '\uFFFD'
      continue
    }
    out += String.fromCodePoint(codepoint)
  }
  return out
}

function decodeQueryPart(value) {
  const text = String(value ?? '').replace(/\+/g, ' ')
  let out = ''
  let index = 0
  while (index < text.length) {
    if (text.charCodeAt(index) === 0x25 && /^[0-9a-f]{2}$/i.test(text.slice(index + 1, index + 3))) {
      const bytes = []
      while (
        index < text.length
        && text.charCodeAt(index) === 0x25
        && /^[0-9a-f]{2}$/i.test(text.slice(index + 1, index + 3))
      ) {
        bytes.push(parseInt(text.slice(index + 1, index + 3), 16))
        index += 3
      }
      out += decodeUtf8Bytes(bytes)
      continue
    }
    out += text[index]
    index++
  }
  return out
}

function parseQueryPairs(text) {
  const params = new Map()
  for (const pair of String(text || '').split('&')) {
    if (!pair) continue
    const index = pair.indexOf('=')
    const rawName = index >= 0 ? pair.slice(0, index) : pair
    const rawValue = index >= 0 ? pair.slice(index + 1) : ''
    const name = decodeQueryPart(rawName)
    const value = decodeQueryPart(rawValue)
    if (!params.has(name)) params.set(name, value)
  }
  return params
}

function parseInviteUrl(value) {
  const text = String(value || '').trim()
  if (!text) return undefined
  const decoded = text.replace(/%23/gi, '#')
  const openpgp = /^OPENPGP4FPR:\s*([^#&]+)(?:#([\s\S]*))?$/i.exec(decoded)
  let fragment
  if (openpgp) {
    fragment = openpgp[1] + (openpgp[2] ? `&${openpgp[2]}` : '')
  } else {
    const hash = decoded.indexOf('#')
    fragment = hash >= 0 ? decoded.slice(hash + 1) : decoded.replace(/^https?:\/\/[^/]+\/?/i, '')
  }
  const [rawFingerprint, ...pairs] = fragment.split('&')
  const fingerprint = normalizeFingerprint(rawFingerprint)
  const params = parseQueryPairs(pairs.join('&'))
  const get = (key) => String(params.get(key) || '')
  return {
    fingerprint,
    address: get('a').toLowerCase(),
    name: get('n'),
    version: get('v'),
    auth: get('s'),
    inviteNumber: get('i') || get('j'),
    relays: get('r'),
    groupID: get('x'),
    groupName: get('g'),
    broadcastName: get('b'),
  }
}

const MAIL_TEST_FIELDS = [
  'address', 'imapHost', 'imapPort', 'imapSecurity', 'imapUser', 'imapPassword', 'imapMailbox',
  'smtpHost', 'smtpPort', 'smtpSecurity', 'smtpUser', 'smtpPassword',
  'verifyCertificate', 'pollIntervalMs',
]

function mailTestKey(settings = {}) {
  const values = settings || {}
  return JSON.stringify(MAIL_TEST_FIELDS.map((key) => [key, values[key] ?? '']))
}

function mailTestCurrent(settings = {}, status = {}, mailTest = null, appliedMailKey = '') {
  const key = mailTestKey(settings)
  if (mailTest?.ok === true && mailTest?.key === key) return true
  return Boolean(
    status?.configured === true
    && status?.running === true
    && appliedMailKey
    && appliedMailKey === key,
  )
}

function safeFingerprint(value) {
  try {
    return normalizeFingerprint(value)
  } catch {
    return ''
  }
}

function escapeMarkdown(value, maxLength = 2000) {
  return String(value ?? '')
    .replace(/[\r\n\x00-\x1f\x7f]+/g, ' ')
    .replace(/([\\`*_{}\[\]()#!|>~<])/g, '\\$1')
    .slice(0, maxLength)
}

function setupReadiness(settings = {}, status = {}, extra = {}) {
  const values = settings || {}
  const current = status || {}
  const mode = String(values.remoteMode || current.remoteMode || 'securejoin').toLowerCase() === 'autocrypt'
    ? 'autocrypt'
    : 'securejoin'
  const pinnedContact = String(values.pinnedContact || current.pinnedContact || '').trim().toLowerCase()
  const fingerprint = safeFingerprint(values.pinnedFingerprint || current.pinnedFingerprint)
  const hasAuth = Boolean(values.hasSecureJoinAuth || values.secureJoinAuth || current.secureJoin?.hasAuth)
  const hasImapPassword = Boolean(values.hasImapPassword || values.imapPassword)
  const hasSmtpPassword = Boolean(values.hasSmtpPassword || values.smtpPassword)
  const mailReady = Boolean(
    values.address
    && values.imapHost
    && values.smtpHost
    && hasImapPassword
    && hasSmtpPassword,
  )
  const liveContact = String(current.pinnedContact || '').trim().toLowerCase()
  const liveFingerprint = safeFingerprint(current.pinnedFingerprint)
  const applied = Boolean(current.configured && current.running)
    && liveContact === pinnedContact
    && liveFingerprint === fingerprint
  const secureJoinVerified = Boolean(current.verified)
  const learned = Boolean(current.learnedFingerprint && current.learnedFingerprint === fingerprint)
  const established = Boolean(current.established || learned)
  const verified = mode === 'autocrypt' ? established && learned : secureJoinVerified

  const steps = [
    {
      id: 'mail',
      label: 'Mail account works',
      done: mailReady && (extra.mailTestOk === true || !extra.mailTestAvailable),
      hint: mailReady
        ? (extra.mailTestOk === true ? 'IMAP and SMTP login verified' : 'Run "Test IMAP + SMTP"')
        : 'Bot address, IMAP/SMTP hosts and passwords are required',
    },
    {
      id: 'pin',
      label: 'Pinned contact and fingerprint',
      done: Boolean(pinnedContact && fingerprint),
      hint: pinnedContact && fingerprint
        ? `${escapeMarkdown(pinnedContact)} · ${escapeMarkdown(fingerprint)}`
        : (mode === 'securejoin'
          ? 'Paste the invite URL and click "Fill SecureJoin fields", or enter both manually'
          : 'Enter the pinned address and OpenPGP fingerprint manually'),
    },
  ]
  if (mode === 'securejoin') {
    steps.push({
      id: 'auth',
      label: 'Invite auth code (s=)',
      done: hasAuth,
      hint: hasAuth ? 'Saved locally and hidden' : 'Required; paste the s= value from the contact invite',
    })
  }
  steps.push({
    id: 'apply',
    label: 'Apply settings',
    done: applied,
    hint: applied
      ? 'Bridge is running with these pinned values'
      : 'Click "Save & restart" before starting the handshake',
  })
  steps.push({
    id: 'verify',
    label: mode === 'securejoin' ? 'SecureJoin verified' : 'Autocrypt key confirmed',
    done: verified,
    hint: verified
      ? 'Ready: only this pinned contact can drive OpenCode'
      : (mode === 'securejoin'
        ? 'Start SecureJoin, then wait for the contact to answer'
        : 'Send the Autocrypt request, then wait for a matching reply'),
  })

  const firstPending = steps.find((step) => !step.done)
  const prerequisites = steps.slice(0, -1).every((step) => step.done)
  return {
    mode,
    steps,
    next: firstPending
      ? { id: firstPending.id, label: firstPending.label, hint: firstPending.hint }
      : { id: 'done', label: 'Setup complete', hint: '' },
    mailReady,
    applied,
    verified,
    established,
    secureJoinVerified,
    learned,
    canStartSecureJoin: mode === 'securejoin' && prerequisites && !verified,
    canStartHandshake: mode === 'autocrypt' && prerequisites && !verified,
    canResetContact: applied,
  }
}

function secureJoinProgress(status = {}) {
  const join = status?.secureJoin || {}
  const step = String(join.status || 'idle')
  const reached = {
    request: ['request-sent', 'pubkey-received', 'auth-sent', 'verified'].includes(step),
    pubkey: ['pubkey-received', 'auth-sent', 'verified'].includes(step),
    auth: ['auth-sent', 'verified'].includes(step),
    confirmed: step === 'verified',
  }
  const pending = ['request-sent', 'pubkey-received', 'auth-sent'].includes(step)
  const lines = [
    `- [${reached.request ? 'x' : ' '}] Sent \`vc-request-pubkey\` to ${escapeMarkdown(join.address || status?.pinnedContact || 'the pinned contact')}`,
    `- [${reached.pubkey ? 'x' : ' '}] Received signed \`vc-pubkey\` with the pinned fingerprint`,
    `- [${reached.auth ? 'x' : ' '}] Sent encrypted \`vc-request-with-auth\``,
    `- [${reached.confirmed ? 'x' : ' '}] Received \`vc-contact-confirm\` — verified`,
  ]
  if (step === 'error') lines.push('', `**Failed:** ${escapeMarkdown(status?.lastError || 'SecureJoin error')}`)
  if (step === 'cancelled') lines.push('', 'Cancelled. Nothing else will be accepted until you start again.')
  if (pending) lines.push('', 'Waiting for the contact. Keep both mail clients open; greylisting can delay a reply.')
  return {
    step,
    pending,
    failed: step === 'error',
    cancelled: step === 'cancelled',
    verified: step === 'verified',
    lines,
    markdown: lines.join('\n'),
  }
}

function setupMarkdown(readiness) {
  const value = readiness || setupReadiness()
  const lines = [
    `**Next:** ${value.next.label}${value.next.hint ? ` — ${value.next.hint}` : ''}`,
    '',
    ...value.steps.map((step) => (
      `- [${step.done ? 'x' : ' '}] **${step.label}**${step.hint ? ` — ${step.hint}` : ''}`
    )),
  ]
  return lines.join('\n')
}

module.exports = {
  SETTING_SPECS,
  SETTING_KEYS,
  SECRET_KEYS,
  HOST_KEYS,
  UI_DEFAULTS,
  MAIL_TEST_FIELDS,
  normalizeHost,
  positiveInteger,
  normalizeFingerprint,
  parseInviteUrl,
  mailTestKey,
  mailTestCurrent,
  escapeMarkdown,
  setupReadiness,
  secureJoinProgress,
  setupMarkdown,
}
