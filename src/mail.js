import { createHash } from 'node:crypto'
import { mkdir, open, unlink } from 'node:fs/promises'
import path from 'node:path'
import { pathToFileURL } from 'node:url'
import { isIP } from 'node:net'
import { ImapFlow } from 'imapflow'
import { simpleParser } from 'mailparser'
import nodemailer from 'nodemailer'
import { decryptMessage, keyFingerprint, validatePeerKeyUpdate } from './crypto.js'
import { parseAutocryptHeaders, publicKeyToBase64 } from './headers.js'
import { extractArmored, hasHeaderProtection, headerValues, isEncrypted, parseDispositionNotification, parseDispositionReport, parseRawHeaders, safeFilename, safeHeaderValue } from './mime.js'

export const ALLOWED_ATTACHMENT_TYPES = new Set([
  'image/jpeg', 'image/png', 'image/gif', 'image/webp',
  'text/html', 'text/plain', 'text/markdown', 'application/pdf',
])

/** Bound the number of files one authenticated message can create on disk. */
export const MAX_INBOUND_ATTACHMENTS = 20

/** Spam filters may wrap a message in message/rfc822; bound unwrap recursion. */
const MAX_RFC822_WRAPPER_DEPTH = 3

export function sleep(ms, signal) {
  return new Promise((resolve) => {
    if (signal.aborted) return resolve()
    const done = () => { clearTimeout(timer); signal.removeEventListener('abort', done); resolve() }
    const timer = setTimeout(done, ms)
    signal.addEventListener('abort', done, { once: true })
  })
}

/** Read the sender from the header block only; never from message body text. */
export function fromAddress(raw) {
  const value = parseRawHeaders(raw).get('from')
  if (!value) return undefined
  const match = /<([^<>\s@]+@[^<>\s>]+)>/.exec(value) || /([^\s<>,;@]+@[^\s<>,;]+)/.exec(value)
  return match ? match[1].toLowerCase() : undefined
}

/**
 * Spam scanners sometimes wrap the original message in a multipart/mixed
 * container with a single message/rfc822 attachment. Return that nested raw
 * message for re-validation, or null when the shape is anything else.
 */
async function unwrapSingleRfc822(raw) {
  const headers = parseRawHeaders(raw)
  const contentType = String(headers.get('content-type') || '').toLowerCase()
  if (!/^multipart\/mixed(?:\s*;|$)/.test(contentType)) return null
  let parsed
  try {
    parsed = await simpleParser(raw, { skipHtmlToText: true, skipTextToHtml: true })
  } catch {
    return null
  }
  const attachments = parsed.attachments || []
  if (attachments.length !== 1) return null
  const attachment = attachments[0]
  const partType = String(attachment.contentType || '').split(';')[0].trim().toLowerCase()
  if (partType !== 'message/rfc822') return null
  const content = attachment.content
  const inner = Buffer.isBuffer(content)
    ? content
    : (content instanceof Uint8Array ? Buffer.from(content) : null)
  return inner?.length ? inner : null
}

/** Flatten IDs and display names that came from RFC 2047-decoded headers. */
function cleanInboundId(value) {
  const id = safeHeaderValue(value, 512).replace(/[<>]/g, '')
  return id ? `<${id}>` : ''
}

function safeDisplayName(value) {
  return safeHeaderValue(value, 120)
}

/** Adapted from opencode-email-sync src/mail/imap.ts (MIT). */
export function imapOptions(cfg, password) {
  const imap = cfg.imap
  return {
    host: imap.host,
    port: imap.port,
    secure: imap.security === 'tls',
    doSTARTTLS: imap.security === 'starttls',
    auth: { user: imap.user, pass: password },
    logger: false,
    tls: {
      servername: isIP(imap.host) ? undefined : imap.host,
      rejectUnauthorized: imap.verifyCertificate,
    },
    disableAutoIdle: true,
    socketTimeout: Math.max(60_000, imap.pollIntervalMs * 2),
    connectionTimeout: 10_000,
    greetingTimeout: 10_000,
    maxLiteralSize: cfg.maxMessageBytes,
    maxResponseSize: cfg.maxMessageBytes + 65_536,
    maxLineLength: 65_536,
  }
}

const checkpointKey = (mailbox) => `imap:${mailbox}`

function checkpointStart(store, mailbox, validity, uidNext) {
  const raw = store.get(checkpointKey(mailbox))
  if (!raw) {
    store.set(checkpointKey(mailbox), { validity, uid: uidNext - 1 })
    return uidNext
  }
  if (raw.validity !== validity) {
    store.set(checkpointKey(mailbox), { validity, uid: 0 })
    return 1
  }
  return raw.uid + 1
}

export async function deleteProcessedMessage(client, uid, log) {
  try {
    await client.messageDelete(uid, { uid: true })
    return true
  } catch (error) {
    log(`Could not delete processed message UID ${uid}: ${error.message}`)
    return false
  }
}

/** Ported from opencode-email-sync: IDLE with a periodic reconciliation wake-up. */
export async function startImap(
  cfg,
  store,
  onMessage,
  signal,
  log,
  clientFactory = (options) => new ImapFlow(options),
  onDiagnostic = () => {},
  onDebug = () => {},
) {
  const trace = (event, detail) => {
    try {
      onDebug(event, detail)
    } catch {}
  }
  let failures = 0
  while (!signal.aborted) {
    trace('connect', `host=${cfg.imap.host}:${cfg.imap.port} user=${cfg.imap.user} mailbox=${cfg.imap.mailbox}`)
    const client = clientFactory(imapOptions(cfg, cfg.imap.password))
    // "push" is set only when the server announced new mail during IDLE;
    // every other reconciliation wake-up (IDLE timeout, no-IDLE fallback) is
    // an interval poll. Startup and reconnect fetches are unlabelled.
    let fetchSource = ''
    let pushReceived = false
    client.on('error', (error) => {
      trace('error', error?.message || 'IMAP connection error; reconnecting')
      log('IMAP connection error; reconnecting')
    })
    client.on('exists', (data) => {
      trace('exists', `idling=${Boolean(client.idling)} count=${data?.count ?? ''}`)
      if (client.idling) {
        pushReceived = true
        void client.noop().catch(() => {})
      }
    })
    const abort = () => client.close()
    signal.addEventListener('abort', abort, { once: true })
    try {
      await client.connect()
      await client.mailboxOpen(cfg.imap.mailbox)
      failures = 0
      while (!signal.aborted && client.usable) {
        const mailbox = client.mailbox
        if (!mailbox) throw new Error('IMAP mailbox unavailable')
        const validity = String(mailbox.uidValidity)
        const start = checkpointStart(store, cfg.imap.mailbox, validity, mailbox.uidNext)
        trace(
          'mailbox',
          `mailbox=${cfg.imap.mailbox} uidValidity=${validity} uidNext=${mailbox.uidNext} existing=${mailbox.exists} `
            + `fetchFromUid=${start} source=${fetchSource || 'startup'}`,
        )
        if (mailbox.exists > 0) {
          const metadata = []
          for await (const message of client.fetch(`${start}:*`, { uid: true, size: true }, { uid: true })) {
            if (message.uid >= start) metadata.push({ uid: message.uid, size: message.size ?? Infinity })
          }
          metadata.sort((a, b) => a.uid - b.uid)
          if (metadata.length) {
            trace('fetch-list', `source=${fetchSource || 'startup'} fromUid=${start} count=${metadata.length} uids=${metadata.slice(0, 20).map((m) => m.uid).join(',')}`)
          }
          for (const message of metadata) {
            if (signal.aborted) break
            const key = checkpointKey(cfg.imap.mailbox)
            const source = fetchSource || 'startup'
            if (message.size > cfg.maxMessageBytes) {
              store.set(key, { validity, uid: message.uid })
              trace('fetch-skip', `uid=${message.uid} source=${source} reason=oversized bytes=${message.size}`)
              continue
            }
            const fetched = await client.fetchOne(message.uid, { source: true }, { uid: true })
            if (fetched?.source) {
              trace('fetch', `uid=${message.uid} source=${source} bytes=${fetched.source.length}`)
              try {
                // `false` means retry: keep the checkpoint behind this UID.
                // `'skip'` means quarantine: advance the checkpoint but leave
                // the mail in the mailbox for a later rescan, with no deletion.
                const result = await onMessage(fetched.source)
                if (fetchSource === 'push' || fetchSource === 'poll') {
                  try {
                    onDiagnostic({ source: fetchSource, uid: message.uid, result })
                  } catch {}
                }
                if (result === 'skip') {
                  store.set(key, { validity, uid: message.uid })
                  trace('checkpoint', `uid=${message.uid} outcome=quarantined`)
                  log(`Inbound message UID ${message.uid} was quarantined`)
                } else if (result !== false) {
                  store.set(key, { validity, uid: message.uid })
                  trace('checkpoint', `uid=${message.uid} outcome=handled`)
                  if (cfg.imap.deleteAfterRead) await deleteProcessedMessage(client, message.uid, log)
                } else {
                  trace('checkpoint', `uid=${message.uid} outcome=retry`)
                  log(`Inbound message UID ${message.uid} will be retried`)
                }
              } catch (error) {
                trace('handler-error', `uid=${message.uid} error=${error?.message || error}`)
                log(`Failed to handle message UID ${message.uid}: ${error.message}`)
              }
            }
          }
        }
        if (client.capabilities.has('IDLE')) {
          pushReceived = false
          trace('idle', `timeoutMs=${cfg.imap.pollIntervalMs}`)
          const idle = client.idle()
          const wake = new AbortController()
          const stopWake = () => wake.abort()
          signal.addEventListener('abort', stopWake, { once: true })
          try {
            await Promise.race([idle, sleep(cfg.imap.pollIntervalMs, wake.signal)])
            if (!signal.aborted && client.usable) await client.noop()
            await idle
          } finally {
            wake.abort()
            signal.removeEventListener('abort', stopWake)
          }
          fetchSource = pushReceived ? 'push' : 'poll'
          trace('wake', `source=${fetchSource} pushReceived=${pushReceived}`)
        } else {
          trace('no-idle', `pollIntervalMs=${cfg.imap.pollIntervalMs}`)
          await sleep(cfg.imap.pollIntervalMs, signal)
          if (!signal.aborted) await client.noop()
          fetchSource = 'poll'
        }
      }
    } catch (error) {
      trace('loop-error', error?.message || String(error))
      if (!signal.aborted) log(`IMAP loop error: ${error.message}`)
    } finally {
      signal.removeEventListener('abort', abort)
      client.close()
    }
    if (!signal.aborted) {
      await sleep(Math.min(60_000, 1_000 * 2 ** Math.min(failures++, 6)), signal)
    }
  }
  trace('stopped', 'IMAP loop stopped')
  log('IMAP loop stopped')
}

/** Re-read messages already in the mailbox without rewinding the live IDLE loop. */
export async function rescanMailbox(
  cfg,
  store,
  onMessage,
  log,
  signal = new AbortController().signal,
  clientFactory = (options) => new ImapFlow(options),
  onDebug = () => {},
) {
  const trace = (event, detail) => {
    try {
      onDebug(event, detail)
    } catch {}
  }
  trace('connect', `host=${cfg.imap.host}:${cfg.imap.port} user=${cfg.imap.user} mailbox=${cfg.imap.mailbox}`)
  const client = clientFactory(imapOptions(cfg, cfg.imap.password))
  const abort = () => client.close()
  signal.addEventListener('abort', abort, { once: true })
  try {
    await client.connect()
    await client.mailboxOpen(cfg.imap.mailbox)
    const mailbox = client.mailbox
    if (!mailbox) throw new Error('IMAP mailbox unavailable')
    const validity = String(mailbox.uidValidity)
    const checkpoint = checkpointKey(cfg.imap.mailbox)
    trace('mailbox', `mailbox=${cfg.imap.mailbox} uidValidity=${validity} uidNext=${mailbox.uidNext} existing=${mailbox.exists} source=rescan`)
    const metadata = []
    for await (const message of client.fetch('1:*', { uid: true, size: true }, { uid: true })) {
      if (signal.aborted) break
      if (message.uid) metadata.push({ uid: message.uid, size: message.size ?? Infinity })
    }
    metadata.sort((a, b) => a.uid - b.uid)
    trace('fetch-list', `source=rescan count=${metadata.length} uids=${metadata.slice(-20).map((m) => m.uid).join(',')}`)
    let processed = 0
    for (const message of metadata) {
      if (signal.aborted) break
      if (message.size > cfg.maxMessageBytes) {
        trace('fetch-skip', `uid=${message.uid} source=rescan reason=oversized bytes=${message.size}`)
        log(`Rescan skipped oversized message UID ${message.uid}`)
        continue
      }
      const fetched = await client.fetchOne(message.uid, { source: true }, { uid: true })
      if (!fetched?.source) continue
      trace('fetch', `uid=${message.uid} source=rescan bytes=${fetched.source.length}`)
      try {
        const result = await onMessage(fetched.source)
        if (result === false) {
          trace('checkpoint', `uid=${message.uid} outcome=retry`)
          log(`Rescan will retry message UID ${message.uid}`)
          continue
        }
        const current = store.get(checkpoint)
        const previousUid = current && current.validity === validity ? Number(current.uid) || 0 : 0
        store.set(checkpoint, { validity, uid: Math.max(previousUid, message.uid) })
        if (result === 'skip') {
          trace('checkpoint', `uid=${message.uid} outcome=quarantined`)
          log(`Rescan quarantined message UID ${message.uid}; it stays in the mailbox`)
          continue
        }
        trace('checkpoint', `uid=${message.uid} outcome=handled`)
        if (cfg.imap.deleteAfterRead) await deleteProcessedMessage(client, message.uid, log)
        processed += 1
      } catch (error) {
        trace('handler-error', `uid=${message.uid} error=${error?.message || error}`)
        log(`Rescan failed to handle message UID ${message.uid}: ${error.message}`)
      }
    }
    return { processed, total: metadata.length }
  } finally {
    signal.removeEventListener('abort', abort)
    client.close()
  }
}

/** Adapted from opencode-email-sync src/mail/smtp.ts (MIT). */
export function smtpOptions(cfg) {
  const smtp = cfg.smtp
  return {
    host: smtp.host,
    port: smtp.port,
    secure: smtp.security === 'tls',
    requireTLS: smtp.security === 'starttls',
    ignoreTLS: smtp.security === 'plain',
    auth: { user: smtp.user, pass: smtp.password },
    tls: {
      servername: isIP(smtp.host) ? undefined : smtp.host,
      rejectUnauthorized: smtp.verifyCertificate,
    },
    connectionTimeout: 10_000,
    greetingTimeout: 10_000,
    socketTimeout: 20_000,
  }
}

/** Check IMAP login/mailbox access and SMTP auth without sending any mail. */
export async function testMailAccount(cfg, options = {}) {
  const result = { imap: false, smtp: false, errors: [] }
  if (!options.skipImap) {
    const imap = new ImapFlow(imapOptions(cfg, cfg.imap.password))
    try {
      await imap.connect()
      await imap.mailboxOpen(cfg.imap.mailbox || 'INBOX')
      result.imap = true
    } catch {
      // Do not return banners, host details or other server diagnostics to RPC.
      result.errors.push('IMAP: connection or authentication failed')
    } finally {
      try { imap.close() } catch {}
    }
  }
  if (!options.skipSmtp) {
    const transport = nodemailer.createTransport(smtpOptions(cfg))
    try {
      await transport.verify()
      result.smtp = true
    } catch {
      result.errors.push('SMTP: connection or authentication failed')
    } finally {
      transport.close()
    }
  }
  return result
}

export function createSender(cfg) {
  const options = smtpOptions(cfg)
  return {
    async send(raw, to, sendOptions = {}) {
      const transport = nodemailer.createTransport(options)
      try {
        // RFC 8098 requires a null envelope sender for MDNs so that no DSN is
        // generated in response. Nodemailer encodes '' as MAIL FROM:<>.
        const envelopeFrom = sendOptions.envelopeFrom ?? cfg.address
        await transport.sendMail({ envelope: { from: envelopeFrom, to: [to] }, raw })
      } finally {
        transport.close()
      }
    },
  }
}

function planInboundAttachments(cfg, attachments, log) {
  const planned = []
  for (const attachment of attachments || []) {
    if (planned.length >= MAX_INBOUND_ATTACHMENTS) {
      log(`Skipping remaining attachments after ${MAX_INBOUND_ATTACHMENTS} files`)
      break
    }
    const filename = safeFilename(attachment.filename || attachment.contentId || 'attachment')
    const contentType = String(attachment.contentType || '').split(';')[0].toLowerCase()
    const size = attachment.content?.byteLength || 0
    if (!ALLOWED_ATTACHMENT_TYPES.has(contentType)) {
      log(`Skipping unsupported attachment type ${contentType} (${filename})`)
      continue
    }
    if (size > cfg.maxAttachmentBytes) {
      log(`Skipping oversized attachment ${filename} (${size} bytes)`)
      continue
    }
    planned.push({ filename, contentType, content: attachment.content })
  }
  return planned
}

/** Persist already-validated attachment content with exclusive-create files. */
export async function saveInboundAttachments(cfg, planned, messageId, log) {
  const saved = []
  if (!planned?.length) return saved
  await mkdir(cfg.attachmentDir, { recursive: true, mode: 0o700 })
  const hash = createHash('sha256').update(messageId || String(Date.now())).digest('hex').slice(0, 12)
  for (const attachment of planned) {
    const base = `${hash}-${attachment.filename}`
    let target = ''
    let handle
    for (let attempt = 0; attempt < 100; attempt += 1) {
      const candidate = path.join(cfg.attachmentDir, attempt ? `${base}-${attempt + 1}` : base)
      try {
        // O_EXCL refuses existing files and symlinks, so an attacker cannot
        // redirect the write through a pre-placed link in attachmentDir.
        handle = await open(candidate, 'wx', 0o600)
        target = candidate
        break
      } catch (error) {
        if (error.code !== 'EEXIST') {
          log(`Skipping attachment ${attachment.filename}: ${error.message}`)
          break
        }
      }
    }
    if (!handle) {
      if (!target) log(`Skipping attachment ${attachment.filename}: no free filename`)
      continue
    }
    try {
      await handle.writeFile(attachment.content)
    } catch (error) {
      log(`Skipping attachment ${attachment.filename}: ${error.message}`)
      await handle.close().catch(() => {})
      await unlink(target).catch(() => {})
      continue
    }
    await handle.close().catch(() => {})
    saved.push({
      filename: attachment.filename,
      contentType: attachment.contentType,
      path: target,
      uri: pathToFileURL(target).href,
      description: `Email attachment ${attachment.filename} (${attachment.contentType})`,
    })
  }
  return saved
}

async function fingerprintMatches(keydata, fingerprint) {
  if (!keydata) return false
  try {
    return (await keyFingerprint(keydata)) === fingerprint
  } catch {
    return false
  }
}

/** Find a usable verification key for an encrypted pinned-contact message. */
async function resolvePinnedVerificationKey(outerAutocrypt, pinned, knownKeyB64) {
  // Prefer the key already pinned/learned. An unauthenticated outer Autocrypt
  // header must not override the known key with a same-fingerprint variant.
  for (const candidate of [knownKeyB64, outerAutocrypt?.keydata]) {
    if (await fingerprintMatches(candidate, pinned.fingerprint)) return candidate
  }
  throw new Error('cannot verify encrypted message: no key with the pinned fingerprint is available')
}

/** Read SecureJoin v3 headers; encrypted transitions must use inner headers only. */
export function secureJoinFrom(outerHeaders, innerHeaders, allowOuterFallback = true) {
  const value = (name) => {
    for (const headers of (allowOuterFallback ? [innerHeaders, outerHeaders] : [innerHeaders])) {
      const found = headers instanceof Map ? headers.get(name) : headers?.[name]
      if (found) return String(found).trim()
    }
    return ''
  }
  const step = value('secure-join')
  if (!step) return undefined
  return {
    step,
    auth: value('secure-join-auth'),
    fingerprint: value('secure-join-fingerprint'),
  }
}

/** Receive a raw RFC 822 message and return normalized text, attachments and peer key. */
export async function parseIncoming(raw, cfg, identity, log, pinned = cfg.pinned || {}, knownKeyB64 = '', options = {}) {
  const rawHeaders = parseRawHeaders(raw)
  const encrypted = isEncrypted(rawHeaders)
  const sender = fromAddress(raw)
  if (pinned.contact && sender && sender !== pinned.contact) {
    throw new Error(`message from ${sender} does not match pinned contact ${pinned.contact}`)
  }

  const outerAutocrypt = parseAutocryptHeaders(headerValues(raw, 'autocrypt'), sender)
  // Spam filters may wrap a real signed/encrypted message in an unencrypted
  // multipart/mixed envelope with no outer Autocrypt header. Unwrap only a
  // single message/rfc822 from the pinned contact, then re-run every gate on
  // the inner message. Nothing from the wrapper is trusted or persisted.
  if (!encrypted && pinned.contact && sender === pinned.contact && !outerAutocrypt) {
    const wrapped = await unwrapSingleRfc822(raw)
    if (wrapped) {
      const depth = Number(options.wrapDepth) || 0
      if (depth >= MAX_RFC822_WRAPPER_DEPTH) {
        throw new Error('message/rfc822 wrapper nesting is too deep')
      }
      log(`Unwrapping nested message/rfc822 from ${sender}`)
      return parseIncoming(wrapped, cfg, identity, log, pinned, knownKeyB64, {
        ...options,
        wrapDepth: depth + 1,
      })
    }
  }
  let entity = raw
  let signatureVerified = false
  let verificationKeyB64 = pinned.keyB64 || ''

  if (encrypted) {
    const armored = extractArmored(raw)
    if (!armored) throw new Error('multipart/encrypted message has no PGP MESSAGE block')
    if (pinned.fingerprint && !verificationKeyB64) {
      verificationKeyB64 = await resolvePinnedVerificationKey(outerAutocrypt, pinned, knownKeyB64)
    }
    const decrypted = await decryptMessage(armored, identity, verificationKeyB64 || undefined)
    entity = decrypted.data
    signatureVerified = decrypted.signatureVerified
  } else if (pinned.requireEncrypted) {
    throw new Error('plaintext message rejected because AC_REQUIRE_ENCRYPTED is enabled')
  }

  // Delta Chat puts Chat-Disposition-Notification-To in the encrypted inner
  // MIME and names the sender; RFC 8098 clients use Disposition-Notification-To
  // in the outer headers and name the sender or this bridge. Accept all forms
  // from the pinned contact, and always address the MDN back to that contact.
  const innerHeaders = parseRawHeaders(entity)
  const protectedRoot = hasHeaderProtection(innerHeaders)
  if (encrypted && protectedRoot && !String(innerHeaders.get('from') || '').trim()) {
    throw new Error('protected message has no inner From header')
  }
  // For encrypted mail only the signed inner entity may request a receipt;
  // outer headers are modifiable by anyone who can replay the ciphertext.
  // Header Protection also clears any outer receipt request when hp is present.
  const receiptSources = encrypted || protectedRoot ? [entity] : [raw, entity]
  // Delta Chat §16.1: the protected Chat-Disposition-Notification-To header's
  // presence is the request signal and any value is accepted.
  const chatReceiptRequested = receiptSources.some((source) => (
    headerValues(source, 'chat-disposition-notification-to').length > 0
  ))
  const receiptAddresses = receiptSources.flatMap((source) => [
    ...headerValues(source, 'chat-disposition-notification-to'),
    ...headerValues(source, 'disposition-notification-to'),
  ]).flatMap((value) => String(value).split(',').map((entry) => {
    const match = /<([^<>\s@]+@[^<>\s>]+)>|([^\s<>,;@]+@[^\s<>,;]+)/.exec(entry)
    return String(match?.[1] || match?.[2] || '').trim().toLowerCase()
  })).filter(Boolean)
  const receiptTargets = [cfg.address, sender].filter(Boolean).map((value) => String(value).toLowerCase())
  const wantsReceipt = chatReceiptRequested
    || receiptAddresses.some((address) => receiptTargets.includes(address))
  const receiptTarget = receiptAddresses.find((address) => address === sender) || sender
  const receipt = parseDispositionNotification(entity)

  const parsed = await simpleParser(entity, { skipHtmlToText: true, skipTextToHtml: true })
  const subject = safeHeaderValue(parsed.subject || '', 1000)
  const report = parseDispositionReport(entity)
  const keyupdate = Boolean(
    report
    && String(report.disposition || '').trim().toLowerCase() === 'automatic-action/mdn-sent-automatically; processed'
    && !String(report.originalMessageID || '').trim()
    && !String(report.additionalMessageIDs || '').trim()
    && subject.trim().toLowerCase() === 'keyupdate'
  )
  const innerFrom = parsed.from?.value?.[0]?.address?.toLowerCase() || sender
  let innerAutocrypt = parseAutocryptHeaders(headerValues(entity, 'autocrypt'), innerFrom)
  // Delta Chat keyupdate reports may attach the sender key as application/pgp-keys.
  if (!innerAutocrypt && keyupdate) {
    const attachment = (parsed.attachments || []).find((entry) => (
      /application\/(?:pgp-keys|x-pgp-keys)/i.test(String(entry.contentType || ''))
      || /\.(?:asc|key)$/i.test(String(entry.filename || ''))
    ))
    if (attachment?.content) {
      try {
        const bytes = Buffer.from(attachment.content)
        const text = bytes.toString('utf8').trim()
        let keydata = ''
        if (text.includes('-----BEGIN PGP PUBLIC KEY BLOCK-----')) {
          keydata = publicKeyToBase64(text)
        } else if (/^[A-Za-z0-9+/\s]+={0,2}$/.test(text) && text.length > 64) {
          keydata = text.replace(/\s+/g, '')
        } else {
          keydata = bytes.toString('base64')
        }
        if (keydata) innerAutocrypt = { addr: innerFrom, keydata, preferEncrypt: false }
      } catch {
        innerAutocrypt = undefined
      }
    }
  }
  // An outer Autocrypt header is not authenticated. For encrypted mail the
  // signed inner header wins when present, and conflicting keys are rejected.
  if (encrypted && innerAutocrypt && outerAutocrypt && innerAutocrypt.keydata !== outerAutocrypt.keydata) {
    throw new Error('conflicting outer and inner Autocrypt keys')
  }
  const autocrypt = encrypted
    ? (innerAutocrypt || outerAutocrypt)
    : (outerAutocrypt || innerAutocrypt)
  // Delta Chat MDNs have no From header in their inner entity; keep the
  // authenticated outer sender so receipts can be matched to the contact.
  const from = parsed.from?.value?.[0]?.address?.toLowerCase() || sender
  const autocryptKey = autocrypt?.keydata || ''

  if (!from) {
    throw new Error('message has no From header')
  }
  if (pinned.contact && from !== pinned.contact) {
    throw new Error(`message from ${from} does not match pinned contact ${pinned.contact}`)
  }

  if (pinned.fingerprint) {
    if (!encrypted && !autocryptKey) {
      throw new Error('plaintext message has no Autocrypt header with the pinned fingerprint')
    }
    const candidateKey = autocryptKey || verificationKeyB64
    if (!(await fingerprintMatches(candidateKey, pinned.fingerprint))) {
      throw new Error(`Autocrypt key fingerprint does not match pinned fingerprint ${pinned.fingerprint}`)
    }
    // Same-fingerprint refreshed keydata is accepted only when the primary
    // key/subkey bindings validate; different fingerprints were rejected above.
    if (pinned.keyB64 && autocryptKey && autocryptKey !== pinned.keyB64) {
      try {
        await validatePeerKeyUpdate(autocryptKey, pinned.fingerprint)
      } catch (error) {
        throw new Error(`Autocrypt key changed from the already pinned contact key: ${error.message}`)
      }
    }
    if (knownKeyB64 && autocryptKey && autocryptKey !== knownKeyB64) {
      try {
        await validatePeerKeyUpdate(autocryptKey, pinned.fingerprint)
      } catch (error) {
        throw new Error(`Autocrypt key changed from the already learned pinned contact key: ${error.message}`)
      }
    }
    if (encrypted && !signatureVerified) {
      throw new Error('encrypted message is not signed by the pinned contact key')
    }
  } else if (pinned.keyB64) {
    if (!encrypted && !autocrypt) {
      throw new Error('plaintext message has no Autocrypt header matching the pinned contact key')
    }
    if (autocrypt && autocrypt.keydata !== pinned.keyB64) {
      throw new Error('Autocrypt key does not match the pinned contact key')
    }
    if (encrypted && !signatureVerified) {
      throw new Error('encrypted message is not signed by the pinned contact key')
    }
  }

  // For encrypted mail, outer Message-ID/thread headers are unauthenticated.
  // Use the protected inner values, or a deterministic hash of the signed
  // entity, so changing outer headers cannot bypass replay dedupe/routing.
  const messageId = cleanInboundId(encrypted ? parsed.messageId : (parsed.messageId || rawHeaders.get('message-id')))
    || `<${createHash('sha256').update(encrypted ? entity : raw).digest('hex')}@local>`
  const references = (Array.isArray(parsed.references) ? parsed.references : String(parsed.references || '').split(/\s+/))
    .map(cleanInboundId)
    .filter(Boolean)
    .slice(0, 20)
  const plannedAttachments = planInboundAttachments(cfg, parsed.attachments, log)
  const attachments = options.persistAttachments === false
    ? plannedAttachments
    : await saveInboundAttachments(cfg, plannedAttachments, messageId, log)
  const secureJoin = secureJoinFrom(rawHeaders, innerHeaders, !encrypted)
  // Gossip is trusted only from the signed, encrypted inner entity.
  const gossip = encrypted && signatureVerified ? headerValues(entity, 'autocrypt-gossip') : []
  return {
    from,
    fromName: safeDisplayName(parsed.from?.value?.[0]?.name),
    messageId,
    inReplyTo: cleanInboundId(encrypted ? parsed.inReplyTo : (parsed.inReplyTo || rawHeaders.get('in-reply-to'))),
    references,
    subject,
    text: parsed.text || '',
    html: typeof parsed.html === 'string' ? parsed.html : '',
    attachments,
    autocrypt,
    encrypted,
    signatureVerified,
    secureJoin,
    gossip,
    wantsReceipt,
    receiptTarget,
    mdn: receipt,
    keyupdate,
  }
}
