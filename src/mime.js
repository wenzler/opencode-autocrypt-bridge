import { randomInt, randomUUID } from 'node:crypto'
import { autocryptHeader } from './headers.js'

const CRLF = '\r\n'
export const HIDDEN_RECIPIENTS = '"hidden-recipients": ;'
export const OUTER_SUBJECT_PLACEHOLDER = '[...]'
export const OUTER_DATE_MAX_PAST_SECONDS = 6 * 24 * 60 * 60

/** Header Protection protected/hidden sets from Delta Chat §5.1. */
export const PROTECTED_HEADER_NAMES = new Set([
  'return-path', 'auto-submitted', 'autocrypt-setup-message', 'date', 'from',
  'sender', 'reply-to', 'to', 'cc', 'bcc', 'message-id', 'in-reply-to',
  'references', 'secure-join',
])
export const HIDDEN_HEADER_NAMES = new Set([
  'chat-user-avatar', 'chat-group-avatar', 'chat-delete', 'chat-edit',
])
const REPLACED_PROTECTED_IDENTITIES = new Set([
  'from', 'sender', 'reply-to', 'to', 'cc', 'bcc', 'chat-group-past-members', 'list-post',
])

export function isProtectedHeader(name) {
  const key = String(name || '').trim().toLowerCase()
  return key.startsWith('chat-') || PROTECTED_HEADER_NAMES.has(key)
}

export function isHiddenHeader(name) {
  return HIDDEN_HEADER_NAMES.has(String(name || '').trim().toLowerCase())
}

/** True when a MIME header map carries the Delta Chat `hp` parameter. */
export function hasHeaderProtection(headers) {
  const value = headers instanceof Map ? headers.get('content-type') : headers?.['content-type']
  return /(?:^|;)\s*hp\s*=/i.test(String(value || ''))
}

/**
 * Merge nested inner headers into outer headers per Delta Chat §5.2.
 *
 * Hidden outer headers are never trusted. With `hp`, supplied inner headers
 * replace outer values and protected identities are cleared wholesale; without
 * `hp`, non-empty values override and protected headers still win over outer
 * values. Encrypted signed messages discard the outer Subject/List-ID first.
 */
export function mergeProtectedHeaders(outerHeaders, innerHeaders, { encrypted = false } = {}) {
  const toMap = (source) => {
    const map = new Map()
    if (source instanceof Map) {
      for (const [key, value] of source) map.set(String(key).toLowerCase(), value)
    } else {
      for (const [key, value] of Object.entries(source || {})) map.set(String(key).toLowerCase(), value)
    }
    return map
  }
  const outer = toMap(outerHeaders)
  const inner = toMap(innerHeaders)
  const hp = hasHeaderProtection(inner)
  const merged = new Map(outer)
  if (encrypted) {
    merged.delete('subject')
    merged.delete('list-id')
  }
  for (const key of [...merged.keys()]) {
    if (isHiddenHeader(key)) merged.delete(key)
  }
  if (hp) {
    for (const key of REPLACED_PROTECTED_IDENTITIES) merged.delete(key)
  }
  for (const [key, rawValue] of inner) {
    const value = String(rawValue ?? '')
    const nonEmpty = Boolean(value.trim())
    if (hp) {
      // With hp every supplied inner header replaces the outer value; an
      // empty supplied header clears it.
      merged.delete(key)
      if (nonEmpty) merged.set(key, value)
    } else if (isProtectedHeader(key)) {
      // Without hp protected headers still replace previously stored outer
      // values, including clearing them when the protected value is empty.
      merged.delete(key)
      if (nonEmpty) merged.set(key, value)
    } else if (nonEmpty) {
      merged.set(key, value)
    }
  }
  return merged
}

/** RFC 2822 timestamp randomized up to six days in the past (Delta Chat §5.3). */
export function randomizedOuterDate(now = Date.now()) {
  return new Date(now - randomInt(0, OUTER_DATE_MAX_PAST_SECONDS + 1) * 1000).toUTCString()
}

export function encodeHeader(value) {
  const text = String(value || '')
  if (/^[\x20-\x7e]*$/.test(text)) return text
  return `=?UTF-8?B?${Buffer.from(text, 'utf8').toString('base64')}?=`
}

/** Flatten a value so it can never introduce a new RFC 5322 header line. */
export function safeHeaderValue(value, maxLength = 512) {
  return String(value ?? '')
    .replace(/[\r\n\x00-\x1f\x7f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLength)
}

/** Format a display name and address as one safe RFC 5322 mailbox header value. */
export function formatMailbox(name, address) {
  const cleanName = safeHeaderValue(name, 120).replace(/["\\]/g, '')
  const cleanAddress = safeHeaderValue(address, 320)
  if (!cleanName) return `<${cleanAddress}>`
  const encodedName = /^[\x20-\x7e]*$/.test(cleanName) ? `"${cleanName}"` : encodeHeader(cleanName)
  return `${encodedName} <${cleanAddress}>`
}

/** Validate an extra header line; return '' for anything malformed. */
export function safeHeaderLine(value) {
  const text = String(value ?? '').replace(/[\r\n\x00-\x1f\x7f]/g, ' ')
  const colon = text.indexOf(':')
  if (colon <= 0 || !/^[!-9;-~]+$/.test(text.slice(0, colon))) return ''
  return text
}

/** Normalize a Message-ID for use inside angle brackets in a header. */
export function headerMessageId(value) {
  const id = safeHeaderValue(value, 512).replace(/[<>]/g, '')
  return id ? `<${id}>` : ''
}

function base64Lines(buffer) {
  const encoded = Buffer.from(buffer).toString('base64')
  return (encoded.match(/.{1,76}/g) || []).join(CRLF)
}

export function safeFilename(name) {
  const base = String(name || 'attachment')
    .split(/[\\/]/)
    .pop()
    .replace(/[\x00-\x1f\x7f"]/g, '')
    .trim()
  const chars = Array.from(base || 'attachment')
  // Filesystems limit path components by bytes, not UTF-16 code units. Leave
  // room for the message hash prefix and collision suffix.
  while (chars.length && Buffer.byteLength(chars.join(''), 'utf8') > 200) chars.pop()
  return chars.join('') || 'attachment'
}

export function contentTypeOf(filename, declared) {
  const candidate = String(declared || '').split(';')[0].trim()
  if (candidate && !/^application\/octet-stream$/i.test(candidate)
      && /^[A-Za-z0-9!#$&^_.+-]+\/[A-Za-z0-9!#$&^_.+-]+$/.test(candidate)) {
    return candidate.toLowerCase()
  }
  const ext = String(filename).toLowerCase().split('.').pop()
  const types = {
    jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', gif: 'image/gif', webp: 'image/webp',
    html: 'text/html', htm: 'text/html', txt: 'text/plain', md: 'text/markdown',
    pdf: 'application/pdf', json: 'application/json',
  }
  return types[ext] || 'application/octet-stream'
}

function textPart(text) {
  return [
    `Content-Type: text/plain; charset=utf-8${CRLF}`,
    `Content-Transfer-Encoding: base64${CRLF}`,
    CRLF,
    base64Lines(Buffer.from(text || '', 'utf8')),
  ].join('')
}

function attachmentPart(attachment) {
  const filename = safeFilename(attachment.filename)
  const contentType = contentTypeOf(filename, attachment.contentType)
  // A charset parameter is only meaningful for text/* parts. Sending it on
  // image/pdf parts makes some mail clients refuse to render the attachment.
  const charset = contentType.startsWith('text/') ? '; charset=utf-8' : ''
  return [
    `Content-Type: ${contentType}${charset}; name="${filename}"${CRLF}`,
    `Content-Disposition: attachment; filename="${filename}"${CRLF}`,
    `Content-Transfer-Encoding: base64${CRLF}`,
    CRLF,
    base64Lines(attachment.content),
  ].join('')
}


/** Build HP-Outer copies for the minimal outer headers we emit on encrypted mail. */
export function outerHeaderProtection({ from, to, subjectHeader, date, messageIdHeader }) {
  return [
    ...(from ? [`HP-Outer: From: ${safeHeaderValue(from, 320)}`] : []),
    ...(date ? [`HP-Outer: Date: ${safeHeaderValue(date, 128)}`] : []),
    ...(messageIdHeader ? [`HP-Outer: Message-ID: ${safeHeaderValue(messageIdHeader, 512)}`] : []),
    ...(subjectHeader ? [`HP-Outer: Subject: ${safeHeaderValue(subjectHeader, 1000)}`] : []),
    ...(to ? [`HP-Outer: To: ${safeHeaderValue(to, 320)}`] : []),
  ]
}

/** Build the inner MIME entity that is sent in the clear or encrypted as PGP/MIME. */
export function buildInnerMime({
  text,
  attachments = [],
  headers: extraHeaders = [],
  protectedHeaders = false,
}) {
  // Delta Chat reads routing/chat metadata only from protected inner headers on
  // encrypted mail; the standard parameter also marks them for other clients.
  const protection = protectedHeaders ? '; protected-headers="v1"; hp="cipher"' : ''
  if (!attachments.length) {
    // §6.1: a message without attachments remains a single text/plain part.
    const contentType = `text/plain; charset=utf-8${protection}`
    const body = Buffer.from(base64Lines(Buffer.from(text || '', 'utf8')), 'ascii')
    const headers = [
      ...extraHeaders.map(safeHeaderLine).filter(Boolean),
      `MIME-Version: 1.0`,
      `Content-Type: ${contentType}`,
      `Content-Transfer-Encoding: base64`,
      '',
      '',
    ].join(CRLF)
    return {
      contentType,
      body,
      entity: Buffer.concat([Buffer.from(headers, 'utf8'), body]),
    }
  }
  const boundary = `opencode-${randomUUID()}`
  const parts = [textPart(text), ...attachments.map(attachmentPart)]
  const body = parts.map((part) => `--${boundary}${CRLF}${part}${CRLF}`).join('') + `--${boundary}--${CRLF}`
  const contentType = `multipart/mixed; boundary="${boundary}"${protection}`
  const headers = [
    ...extraHeaders.map(safeHeaderLine).filter(Boolean),
    `MIME-Version: 1.0`,
    `Content-Type: ${contentType}`,
    '',
    '',
  ].join(CRLF)
  return {
    contentType,
    body: Buffer.from(body, 'utf8'),
    entity: Buffer.concat([Buffer.from(headers, 'utf8'), Buffer.from(body, 'utf8')]),
  }
}

/**
 * Build the Delta Chat §16.2 MDN shape. The report has the exact human-readable
 * body, Original-Message-ID and displayed disposition, with no Final-Recipient.
 */
export function buildReadReceiptMime({ originalMessageID, headers = [], protectedHeaders = false }) {
  const boundary = `opencode-mdn-${randomUUID()}`
  const original = String(originalMessageID || '').trim().replace(/^<|>$/g, '').replace(/[\r\n]/g, '')
  const fields = [
    `Original-Message-ID: <${original}>`,
    'Disposition: manual-action/MDN-sent-automatically; displayed',
  ].join(CRLF)
  const body = [
    `--${boundary}`,
    'Content-Type: text/plain',
    '',
    'This is a receipt notification.',
    `--${boundary}`,
    'Content-Type: message/disposition-notification',
    '',
    fields,
    '',
    `--${boundary}--`,
    '',
  ].join(CRLF)
  const protection = protectedHeaders ? '; protected-headers="v1"; hp="cipher"' : ''
  const contentType = `multipart/report; report-type=disposition-notification; boundary="${boundary}"${protection}`
  const headerLines = [
    ...headers.map(safeHeaderLine).filter(Boolean),
    'MIME-Version: 1.0',
    `Content-Type: ${contentType}`,
    '',
    '',
  ].join(CRLF)
  return {
    contentType,
    body: Buffer.from(body, 'utf8'),
    entity: Buffer.concat([Buffer.from(headerLines, 'utf8'), Buffer.from(body, 'utf8')]),
  }
}

export function buildPgpMime(armored) {
  const boundary = `opencode-encrypted-${randomUUID()}`
  const body = [
    `--${boundary}${CRLF}`,
    `Content-Type: application/pgp-encrypted${CRLF}`,
    CRLF,
    `Version: 1${CRLF}`,
    CRLF,
    `--${boundary}${CRLF}`,
    `Content-Type: application/octet-stream${CRLF}`,
    `Content-Transfer-Encoding: 7bit${CRLF}`,
    CRLF,
    String(armored).trim(),
    CRLF,
    `--${boundary}--${CRLF}`,
  ].join('')
  return {
    contentType: `multipart/encrypted; protocol="application/pgp-encrypted"; boundary="${boundary}"`,
    body: Buffer.from(body, 'utf8'),
  }
}

export function buildMail({
  cfg,
  to,
  subject,
  inReplyTo,
  messageId,
  publicB64,
  contentType,
  body,
  headers = [],
  from,
  autocryptAddress,
  date,
  toHeader,
  chatVersion = true,
  bridgeMarker = true,
  includeThread = true,
}) {
  const fromAddress = safeHeaderValue(from || formatMailbox(cfg.displayName, cfg.address), 320)
  const toAddress = safeHeaderValue(to, 320)
  const replyId = headerMessageId(inReplyTo)
  const headerLines = [
    `From: ${fromAddress}`,
    `To: ${toHeader ? safeHeaderValue(toHeader, 320) : `<${toAddress}>`}`,
    `Subject: ${encodeHeader(safeHeaderValue(subject, 1000))}`,
    `Date: ${date || new Date().toUTCString()}`,
    `Message-ID: ${headerMessageId(messageId)}`,
    ...(includeThread && replyId ? [`In-Reply-To: ${replyId}`, `References: ${replyId}`] : []),
    ...(publicB64
      ? [`Autocrypt: ${autocryptHeader(autocryptAddress || cfg.address, publicB64, cfg.key.preferEncryptMutual)}`]
      : []),
    // Display-compatibility marker only. It is not a handshake signal and
    // never enables invite-protocol behavior.
    ...(chatVersion ? ['Chat-Version: 1.0'] : []),
    ...(bridgeMarker ? ['X-OpenCode-Autocrypt-Bridge: 1'] : []),
    ...headers.map(safeHeaderLine).filter(Boolean),
    'MIME-Version: 1.0',
    `Content-Type: ${safeHeaderValue(contentType)}`,
    '',
    '',
  ].join(CRLF)
  return Buffer.concat([Buffer.from(headerLines, 'utf8'), Buffer.from(body)])
}

export function parseRawHeaders(raw) {
  const text = Buffer.isBuffer(raw) ? raw.toString('latin1') : String(raw)
  const separator = text.indexOf('\r\n\r\n')
  const lfSeparator = text.indexOf('\n\n')
  // Use the earliest blank line. A later CRLFCRLF inside the body must never
  // pull body lines into the header map.
  const end = separator < 0
    ? (lfSeparator >= 0 ? lfSeparator : text.length)
    : (lfSeparator >= 0 ? Math.min(separator, lfSeparator) : separator)
  const headerText = text.slice(0, end)
  const headers = new Map()
  let current
  for (const line of headerText.split(/\r?\n/)) {
    if (/^[ \t]/.test(line) && current) {
      headers.set(current, `${headers.get(current) || ''} ${line.trim()}`)
      continue
    }
    const colon = line.indexOf(':')
    if (colon <= 0) continue
    current = line.slice(0, colon).trim().toLowerCase()
    headers.set(current, line.slice(colon + 1).trim())
  }
  return headers
}

/** Return every unfolded value of one header, preserving repeated headers. */
export function headerValues(raw, name) {
  const text = Buffer.isBuffer(raw) ? raw.toString('latin1') : String(raw)
  const separator = text.indexOf('\r\n\r\n')
  const lfSeparator = text.indexOf('\n\n')
  // Use the earliest blank line. A later CRLFCRLF inside the body must never
  // pull body lines into the header map.
  const end = separator < 0
    ? (lfSeparator >= 0 ? lfSeparator : text.length)
    : (lfSeparator >= 0 ? Math.min(separator, lfSeparator) : separator)
  const wanted = String(name).toLowerCase()
  const values = []
  let current = ''
  for (const line of text.slice(0, end).split(/\r?\n/)) {
    if (/^[ \t]/.test(line)) {
      if (current) values[values.length - 1] += line.trim()
      continue
    }
    const colon = line.indexOf(':')
    if (colon <= 0) {
      current = ''
      continue
    }
    const key = line.slice(0, colon).trim().toLowerCase()
    current = key === wanted ? line.slice(colon + 1).trim() : ''
    if (current) values.push(current)
  }
  return values
}

function decodeTransferEncoding(value, encoding) {
  const text = String(value || '')
  if (/^\s*base64\s*$/i.test(encoding)) {
    return Buffer.from(text.replace(/\s+/g, ''), 'base64').toString('latin1')
  }
  if (/^\s*quoted-printable\s*$/i.test(encoding)) {
    return text
      .replace(/=\r?\n/g, '')
      .replace(/=([0-9a-f]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
  }
  return text
}

/** Read the machine-readable part of an MDN, including Delta Chat's variant. */
export function parseDispositionReport(raw) {
  const text = (Buffer.isBuffer(raw) ? raw.toString('latin1') : String(raw || '')).replace(/\r\n/g, '\n')
  const separator = text.indexOf('\n\n')
  if (separator < 0) return undefined
  const headers = parseRawHeaders(text.slice(0, separator))
  const contentType = String(headers.get('content-type') || '')
  if (!/^multipart\/report/i.test(contentType)) return undefined
  if (!/report-type\s*=\s*"?disposition-notification"?/i.test(contentType)) return undefined
  const boundary = /(?:^|;)\s*boundary\s*=\s*(?:"([^"]+)"|([^;\s]+))/i.exec(contentType)
  if (!boundary) return undefined
  const marker = `--${boundary[1] || boundary[2]}`
  const body = text.slice(separator + 2)
  let result
  for (const chunk of body.split(marker).slice(1)) {
    if (chunk.startsWith('--')) break
    const partSeparator = chunk.indexOf('\n\n')
    if (partSeparator < 0) continue
    const partHeaders = parseRawHeaders(chunk.slice(0, partSeparator))
    if (!/^message\/disposition-notification/i.test(String(partHeaders.get('content-type') || ''))) continue
    const fields = parseRawHeaders(decodeTransferEncoding(
      chunk.slice(partSeparator + 2),
      String(partHeaders.get('content-transfer-encoding') || ''),
    ))
    const disposition = String(fields.get('disposition') || '')
    if (!disposition) continue
    // RFC 8098 puts the disposition mode after the first semicolon; Delta Chat
    // may send the bare `displayed` form. Anything with extra modifiers is not
    // accepted as an unambiguous read receipt.
    const explicitAction = String(fields.get('action') || '').trim().toLowerCase()
    const dispositionAction = (disposition.includes(';')
      ? disposition.slice(disposition.indexOf(';') + 1)
      : disposition).trim().toLowerCase()
    // RFC 8098's Disposition field is authoritative. A conflicting non-standard
    // Action header must never upgrade a failed/denied report to displayed.
    const action = explicitAction && explicitAction !== dispositionAction ? '' : dispositionAction
    result = {
      disposition,
      action,
      originalMessageID: String(fields.get('original-message-id') || headers.get('in-reply-to') || ''),
      additionalMessageIDs: String(fields.get('additional-message-ids') || ''),
    }
  }
  return result
}

export function parseDispositionNotification(raw) {
  const report = parseDispositionReport(raw)
  if (!report) return undefined
  return {
    disposition: report.disposition,
    action: report.action,
    originalMessageID: report.originalMessageID,
  }
}

export function extractArmored(raw) {
  const text = Buffer.isBuffer(raw) ? raw.toString('utf8') : String(raw)
  const beginMarker = '-----BEGIN PGP MESSAGE-----'
  const endMarker = '-----END PGP MESSAGE-----'
  const begin = text.indexOf(beginMarker)
  if (begin < 0) return undefined
  const end = text.indexOf(endMarker, begin + beginMarker.length)
  if (end < 0) return undefined
  return text.slice(begin, end + endMarker.length)
}

export function isEncrypted(headers) {
  const contentType = String(headers.get('content-type') || '').trim().toLowerCase()
  if (!/^multipart\/encrypted(?:\s*;|$)/.test(contentType)) return false
  return /(?:^|;)\s*protocol\s*=\s*"?application\/pgp-encrypted"?(?:\s*;|$)/.test(contentType)
}
