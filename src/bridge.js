import { createHash, randomUUID } from 'node:crypto'
import { constants } from 'node:fs'
import { open, realpath } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  classifyPermission,
  decisionCode,
  formatDecisionRequest,
  formatPeek,
  formatQuestionRequest,
  formatRemoteHelp,
  parseQuestionAnswers,
} from './commands.js'
import {
  decryptMessage,
  decryptMessageWithPasswordDetailed,
  encryptMimeWithPassword,
  hasUsableEncryptionKey,
  encryptMime,
  keyFingerprint,
  loadIdentity,
  validatePeerKeyUpdate,
  validatePublicKey,
} from './crypto.js'
import {
  ALLOWED_ATTACHMENT_TYPES,
  createSender,
  parseIncoming,
  rescanMailbox,
  saveInboundAttachments,
  secureJoinFrom,
  startImap,
} from './mail.js'
import {
  buildInnerMime,
  buildMail,
  buildPgpMime,
  buildReadReceiptMime,
  contentTypeOf,
  encodeHeader,
  extractArmored,
  formatMailbox,
  headerMessageId,
  headerValues,
  HIDDEN_RECIPIENTS,
  isEncrypted,
  OUTER_SUBJECT_PLACEHOLDER,
  outerHeaderProtection,
  parseRawHeaders,
  randomizedOuterDate,
  safeFilename,
  safeHeaderValue,
} from './mime.js'
import { autocryptGossipHeader, autocryptHeader, parseAutocryptGossipHeaders, parseAutocryptHeaders } from './headers.js'
import {
  formatSessionDirectory,
  normalizeMessageId,
  orderedSessions,
  parseNewSessionArgs,
  parseSessionCommand,
  resolveSessionRef,
  sessionFromSubject,
  withSessionSubject,
} from './session.js'

const hashId = (value) => `msg_ac_${createHash('sha256').update(String(value)).digest('hex').slice(0, 32)}`

/** Compact one-line preview for status diagnostics (about 64 characters). */
export function responsePreview(value, maxLength = 64) {
  const clean = String(value ?? '')
    .replace(/[\r\n\t\x00-\x1f\x7f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
  if (clean.length <= maxLength) return clean
  return `${clean.slice(0, Math.max(0, maxLength - 1))}…`
}

/** Resolve a project path lexically and through symlinks before reading it. */
async function safeProjectPath(root, candidate) {
  const target = path.resolve(candidate)
  if (!root || (target !== root && !target.startsWith(`${root}${path.sep}`))) return ''
  let realTarget
  try {
    const [realRoot, resolved] = await Promise.all([realpath(root), realpath(target)])
    if (resolved !== realRoot && !resolved.startsWith(`${realRoot}${path.sep}`)) return ''
    realTarget = resolved
  } catch {
    return ''
  }
  return realTarget
}

/**
 * Open the canonical file once, check the size on that descriptor, then read
 * from the same descriptor. Avoids stat/read races and refuses symlink swaps.
 */
async function readFileWithinLimit(target, maxBytes) {
  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW || 0)
  const handle = await open(target, flags)
  try {
    const info = await handle.stat()
    if (!info.isFile() || info.size > maxBytes) return null
    const content = await handle.readFile()
    return content.byteLength <= maxBytes ? content : null
  } finally {
    await handle.close().catch(() => {})
  }
}

/** Normalize remote-supplied notes so they cannot forge metadata lines. */
function cleanRemoteNote(value, maxLength = 2_000) {
  return String(value || '')
    .replace(/\r\n?/g, '\n')
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '')
    .replace(/\n+/g, ' ')
    .trim()
    .slice(0, maxLength)
}

const STATE_KEY = 'autocrypt.state'
// Shared across OpenCode processes. Only the instance holding this lease may
// run the IMAP loop, so two plugin loads cannot answer the same mail twice.
const LEASE_KEY = 'autocrypt.bridge.lease'
const LEASE_TTL_MS = 45_000
const LEASE_HEARTBEAT_MS = 10_000
const LEASE_CONFIRM_MS = 250

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

function normalizeLease(value) {
  if (!value || typeof value !== 'object' || typeof value.owner !== 'string') return null
  const renewedAt = Number(value.renewedAt)
  if (!Number.isFinite(renewedAt)) return null
  return { ...value, renewedAt }
}

const OUTBOX_LIMIT = 200
const OUTBOX_BYTES_LIMIT = 20 * 1024 * 1024
const OUTBOX_TTL_MS = 24 * 60 * 60 * 1000
const OUTBOX_INTERVAL_MS = 10_000
const OUTBOX_BASE_DELAY_MS = 15_000
const OUTBOX_MAX_DELAY_MS = 15 * 60_000

const INBOUND_MAX_ATTEMPTS = 3
const INBOUND_RETRY_BASE_MS = 10_000
const INBOUND_RETRY_MAX_MS = 5 * 60_000

const WATCH_RECHECK_MS = 250
const QUESTION_REPLY_TIMEOUT_MS = 30_000
const STOP_SETTLE_MS = 500
const DEBUG_MAX_ENTRIES = 1_000
const DEBUG_DETAIL_LIMIT = 1_200
const SELF_TEST_TTL_MS = 5 * 60_000
const DEBUG_PROBE_HEADER = 'x-opencode-debug-probe'
const DEBUG_ECHO_HEADER = 'x-opencode-debug-echo'
const DEBUG_RESULT_HEADER = 'x-opencode-debug-result'
const DEBUG_PROGRESS_HEADER = 'x-opencode-debug-progress'

const STATE_RECORD_LIMIT = 200
const STATE_RECORD_TTL_MS = 24 * 60 * 60 * 1000

function pruneRecords(collection, limit = STATE_RECORD_LIMIT, ttlMs = STATE_RECORD_TTL_MS) {
  const now = Date.now()
  for (const [key, value] of Object.entries(collection)) {
    const at = Number(value?.createdAt || value?.repliedAt || 0)
    if (!at || now - at > ttlMs) delete collection[key]
  }
  const keep = Object.entries(collection)
    .sort((a, b) => Number(b[1]?.createdAt || 0) - Number(a[1]?.createdAt || 0))
    .slice(0, limit)
    .map(([key]) => key)
  for (const key of Object.keys(collection)) {
    if (!keep.includes(key)) delete collection[key]
  }
}

function pruneMap(map, limit = 500) {
  if (map.size <= limit) return
  for (const key of [...map.keys()].slice(0, map.size - limit)) map.delete(key)
}

function pruneSet(set, limit = 1_000) {
  if (set.size <= limit) return
  for (const value of [...set].slice(0, set.size - limit)) set.delete(value)
}

/**
 * Native events exposed to server plugins. OpenCode V2 streams assistant text
 * as `session.text.delta`; `message.part.delta` is TUI-only and is rejected by
 * `ctx.event.subscribe`, so subscribing to it silently disables progress mail.
 */
export const BRIDGE_WATCH_EVENTS = [
  'permission.asked',
  'permission.replied',
  'form.created',
  'form.replied',
  'form.cancelled',
  'session.status',
  'session.idle',
  'session.inbox.delivered',
  'session.text.delta',
  'session.reasoning.delta',
  'session.execution.started',
  'session.execution.succeeded',
  'session.execution.failed',
  'session.step.started',
  'session.step.ended',
  'session.step.failed',
  'session.tool.called',
  'session.tool.success',
  'session.tool.failed',
]

async function loadState(ctx) {
  const stored = await ctx.storage.get(STATE_KEY)
  const data = stored && typeof stored === 'object'
    ? stored
    : {
      sessions: {}, peers: {}, seen: [], threads: {}, sessionContacts: {}, meta: {}, handshake: {},
      watches: {}, pending: {}, questions: {}, sent: {}, outbox: [], aliases: {}, nextAlias: 1,
    }
  data.sessions ||= {}
  data.peers ||= {}
  data.seen ||= []
  data.threads ||= {}
  data.sessionContacts ||= {}
  data.meta ||= {}
  data.handshake ||= {}
  data.watches ||= {}
  data.pending ||= {}
  data.questions ||= {}
  data.sent ||= {}
  data.outbox ||= []
  data.retries ||= {}
  data.quarantine ||= {}
  data.aliases ||= {}
  data.nextAlias = Number(data.nextAlias) || 1
  return {
    data,
    async save() {
      await ctx.storage.set(STATE_KEY, data)
    },
  }
}

export async function createBridge(ctx, cfg, options = {}) {
  const log = options.log || ((message) => console.log(`[autocrypt] ${message}`))
  // Injectable so tests can drive the mail loop and crypto failure paths
  // without opening sockets or changing the real OpenPGP implementation.
  const imapLoop = options.startImap || startImap
  const encryptMimeImpl = options.encryptMime || encryptMime
  const onStatus = options.onStatus || (() => {})
  const onQuestion = options.onQuestion || (() => {})
  const onQuestionAnswer = options.onQuestionAnswer || (() => {})
  const questionReplyTimeoutMs = Number(options.questionReplyTimeoutMs) || QUESTION_REPLY_TIMEOUT_MS
  const identity = options.identity || await loadIdentity(ctx, cfg)
  const selfFingerprint = await keyFingerprint(identity.publicB64)
  const leaseTtlMs = Number(options.leaseTtlMs) || LEASE_TTL_MS
  const leaseHeartbeatMs = Number(options.leaseHeartbeatMs) || LEASE_HEARTBEAT_MS
  const leaseConfirmMs = Number(options.leaseConfirmMs) || LEASE_CONFIRM_MS

  if (cfg.pinned.contact) {
    if (cfg.pinned.keyB64) {
      const actual = await validatePublicKey(cfg.pinned.keyB64, cfg.pinned.fingerprint || undefined)
      cfg.pinned.fingerprint ||= actual
    }
    if (!cfg.pinned.fingerprint) {
      throw new Error('Pinned contact requires pinnedFingerprint')
    }
    log(`Pinned mode: only ${cfg.pinned.contact} with OpenPGP fingerprint ${cfg.pinned.fingerprint} may drive the agent`)
    if (!cfg.pinned.keyB64) log("Pinned key will be learned from the contact's Autocrypt header")
    if (cfg.pinned.requireEncrypted) log('Pinned mode: plaintext messages are rejected')
  }

  const controller = new AbortController()
  // A retired bridge must never overwrite state loaded by its replacement.
  let retired = false
  // During a graceful stop the old bridge still owns the lease while its
  // in-flight sends settle; allow those final outbox updates to persist.
  let allowFinalSaves = false
  const leaseOwner = randomUUID()
  let leaseAttempted = false
  let leaseHeld = false
  let halting = false
  let leaseTimer = null
  let startPromise = null
  const state = await loadState(ctx)
  const persistState = state.save.bind(state)
  state.save = async () => {
    if ((retired || controller.signal.aborted) && !allowFinalSaves) return
    await persistState()
  }
  pruneRecords(state.data.pending)
  pruneRecords(state.data.questions)
  pruneRecords(state.data.retries)
  pruneRecords(state.data.quarantine)

  // Peer trust, handshake state and queued mail belong to one pinned identity.
  // Changing the pin, remote mode or SecureJoin secret must never keep using
  // the old learned key, verified flag or recipients, even if the user did not
  // press Reset contact first.
  const outboxTrust = [
    cfg.pinned.contact,
    cfg.pinned.fingerprint,
    cfg.remote.mode,
    Boolean(cfg.pinned.secureJoin?.auth),
  ].join('|')
  const trust = {
    contact: cfg.pinned.contact,
    fingerprint: cfg.pinned.fingerprint,
    mode: cfg.remote.mode,
    address: cfg.address,
    identity: selfFingerprint,
    authHash: cfg.pinned.secureJoin?.auth
      ? createHash('sha256').update(cfg.pinned.secureJoin.auth).digest('hex').slice(0, 16)
      : '',
  }
  const previousTrust = state.data.meta.autocryptTrust
  const previousOutboxTrust = state.data.meta.autocryptOutboxTrust
  const trustChanged = Boolean(
    (previousTrust && (
      previousTrust.contact !== trust.contact
      || previousTrust.fingerprint !== trust.fingerprint
      || previousTrust.mode !== trust.mode
      || (previousTrust.address && previousTrust.address !== trust.address)
      || (previousTrust.identity && previousTrust.identity !== trust.identity)
      || previousTrust.authHash !== trust.authHash
    ))
    || (!previousTrust && previousOutboxTrust && previousOutboxTrust !== outboxTrust),
  )
  const pinnedPeer = cfg.pinned.contact ? state.data.peers[cfg.pinned.contact] : undefined
  let peerMismatch = false
  if (pinnedPeer?.keydata) {
    try {
      peerMismatch = (await keyFingerprint(pinnedPeer.keydata)) !== cfg.pinned.fingerprint
    } catch {
      peerMismatch = true
    }
  }
  const secureJoinState = state.data.handshake.secureJoin
  const handshakeMismatch = Boolean(
    (secureJoinState?.fingerprint && secureJoinState.fingerprint !== cfg.pinned.fingerprint)
    || (secureJoinState?.address && secureJoinState.address !== cfg.pinned.contact),
  )
  if (trustChanged || peerMismatch || handshakeMismatch) {
    const previousContact = String(
      (previousTrust && previousTrust.contact)
      || (previousOutboxTrust ? previousOutboxTrust.split('|')[0] : '')
      || secureJoinState?.address
      || '',
    )
    state.data.peers = {}
    state.data.handshake = { phase: 'idle', established: false, verified: false, lastError: '' }
    state.data.outbox = []
    state.data.pending = {}
    state.data.questions = {}
    if (previousContact && previousContact !== cfg.pinned.contact) {
      for (const contact of Object.keys(state.data.sessions)) {
        if (contact !== cfg.pinned.contact) delete state.data.sessions[contact]
      }
      for (const contact of Object.keys(state.data.watches)) {
        if (contact !== cfg.pinned.contact) delete state.data.watches[contact]
      }
      for (const [sessionID, contact] of Object.entries(state.data.sessionContacts)) {
        if (contact !== cfg.pinned.contact) delete state.data.sessionContacts[sessionID]
      }
    }
    delete state.data.meta.autocryptBootstrapAt
    log('Reset stored peer trust and queued mail after a pinned-contact or trust change')
  }
  state.data.meta.autocryptTrust = trust
  state.data.meta.autocryptOutboxTrust = outboxTrust

  const store = {
    get(key) {
      return state.data.meta[key]
    },
    set(key, value) {
      state.data.meta[key] = value
      void state.save().catch((error) => log(`Failed to save IMAP checkpoint: ${error.message}`))
    },
  }
  const sender = options.sender || createSender(cfg)
  const queues = new Map()
  // Map of sessionID -> active prompt count. A session can have a steered or
  // queued prompt admitted while an earlier prompt is still running.
  const inFlight = new Map()
  const sessionStatus = new Map()
  const lastWatchNotify = new Map()
  // Map of sessionID -> active prompt records in acceptance order.
  const progress = new Map()
  const watchAnnounced = new Map()
  const pendingWatch = new Map()
  const watchRechecks = new Map()
  const questionReplyTimers = new Map()
  const tasks = new Set()
  let eventsTask = null
  let imapTask = null
  let outboxTimer = null
  let flushingOutbox = false
  const announcedDecisions = new Set()
  const announcingQuestions = new Set()
  const deliveredInboxes = new Set()
  let started = false
  let lastInboundSummary = ''
  const debugEnabled = Boolean(cfg.debug)
  const debugEntries = []
  let debugSeq = 0
  let activeSelfTest = null
  const deltaIgnoredLogged = new Set()
  const deltaDebug = new Map()
  // Credentials must never reach the debug log even if a message body or an
  // error string happens to contain one of them.
  const debugSecrets = [
    cfg.imap?.password,
    cfg.smtp?.password,
    cfg.pinned?.secureJoin?.auth,
    cfg.pinned?.invite?.auth,
    cfg.key?.passphrase,
    cfg.key?.privateKeyArmored,
  ].map((value) => String(value || '')).filter(Boolean).sort((a, b) => b.length - a.length)

  function redactDebug(value, maxLength = DEBUG_DETAIL_LIMIT) {
    let text = String(value ?? '')
      .replace(/-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*PRIVATE KEY-----/g, '[redacted private key]')
    for (const secret of debugSecrets) {
      if (secret) text = text.split(secret).join('[redacted]')
    }
    text = text
      .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, ' ')
      .replace(/\s+/g, ' ')
      .trim()
    return text.length > maxLength ? `${text.slice(0, Math.max(0, maxLength - 1))}…` : text
  }

  function debug(area, event, detail = '') {
    if (!debugEnabled) return
    if (debugEntries.length >= DEBUG_MAX_ENTRIES) debugEntries.shift()
    debugEntries.push({
      seq: ++debugSeq,
      at: new Date().toISOString(),
      area: redactDebug(area, 40),
      event: redactDebug(event, 80),
      detail: redactDebug(detail),
    })
  }

  function selfTestView() {
    if (!activeSelfTest) return null
    return {
      id: String(activeSelfTest.id || ''),
      mode: String(activeSelfTest.mode || ''),
      state: String(activeSelfTest.state || ''),
      sessionID: String(activeSelfTest.sessionID || ''),
      startedAt: Number(activeSelfTest.startedAt || 0),
      updatedAt: Number(activeSelfTest.updatedAt || 0),
      roundTripMs: Number(activeSelfTest.roundTripMs || 0),
      outputs: Number(activeSelfTest.outputs || 0),
      lastError: String(activeSelfTest.lastError || ''),
    }
  }

  function getDebugLog(input = {}) {
    const after = Math.max(0, Number(input.after) || 0)
    const requested = Number(input.limit)
    const limit = Math.min(500, Math.max(1, Number.isFinite(requested) ? requested : 200))
    return {
      enabled: debugEnabled,
      entries: debugEntries.filter((entry) => entry.seq > after).slice(-limit),
      next: debugSeq,
      selfTest: selfTestView(),
    }
  }

  function clearDebugLog() {
    debugEntries.length = 0
    debugSeq = 0
  }

  debug('lifecycle', 'bridge-created', `address=${cfg.address} mode=${cfg.remote.mode} pinned=${cfg.pinned.contact} mailbox=${cfg.imap.mailbox}`)

  function formatInboundSummary(from, subject) {
    const cleanFrom = String(from || '').trim().toLowerCase()
    const cleanSubject = String(subject || '')
      .replace(/[\r\n\t\x00-\x1f\x7f]+/g, ' ')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 80)
    return `${cleanFrom || 'unknown'}${cleanSubject ? ` · ${cleanSubject}` : ''}`
  }

  function rawInboundSummary(raw) {
    try {
      const headers = parseRawHeaders(raw)
      return formatInboundSummary(emailFromHeader(headers.get('from')), headers.get('subject'))
    } catch {
      return formatInboundSummary('', '')
    }
  }

  function recordMailDiagnostic(event) {
    if (!event || (event.source !== 'push' && event.source !== 'poll')) return
    const outcome = event.result === 'skip'
      ? 'quarantined'
      : (event.result === false ? 'retry' : 'handled')
    const summary = lastInboundSummary ? ` · ${lastInboundSummary}` : ''
    const text = `UID ${event.uid} · ${outcome}${summary} · ${new Date().toISOString()}`
    const key = event.source === 'push' ? 'lastPushMessage' : 'lastManualFetchMessage'
    debug('inbound', `imap-${event.source}`, `UID ${event.uid} · ${outcome}${summary}`)
    state.data.meta[key] = text.slice(0, 500)
    void state.save().catch((error) => log(`Failed to save mail diagnostic: ${error.message}`))
  }

  const allowed = (from) => {
    // The pin is the hard gate and takes precedence over the self-address guard.
    if (cfg.pinned.contact) return from === cfg.pinned.contact
    if (from === cfg.address) return false
    return cfg.allowedContacts.includes(from)
  }

  const emailDisabled = () => Boolean(cfg.pinned.contact && state.data.sessions[cfg.pinned.contact] === '')

  function track(promise) {
    const tracked = Promise.resolve(promise)
    tasks.add(tracked)
    tracked.then(
      () => tasks.delete(tracked),
      () => tasks.delete(tracked),
    )
    return promise
  }

  const enqueue = (sessionID, task) => {
    const previous = queues.get(sessionID) || Promise.resolve()
    const next = previous.then(task, task)
    const settled = next.catch((error) => log(`Session ${sessionID} failed: ${error.message}`))
    queues.set(sessionID, settled)
    settled.then(() => {
      if (queues.get(sessionID) === settled) queues.delete(sessionID)
    })
    track(settled)
    return next
  }

  async function setHandshake(patch) {
    state.data.handshake = { ...state.data.handshake, ...patch, updatedAt: Date.now() }
    debug('trust', 'handshake', JSON.stringify(patch))
    await state.save()
    onStatus(await getStatus())
  }

  function seenBefore(messageId) {
    return Boolean(messageId && state.data.seen.includes(messageId))
  }

  async function markSeen(messageId) {
    if (!messageId || seenBefore(messageId)) return
    state.data.seen.push(messageId)
    if (state.data.seen.length > 5_000) state.data.seen = state.data.seen.slice(-5_000)
    await state.save()
  }

  // A failed message must be eligible for retry, so remove the early dedupe
  // marker when handling throws before completion.
  async function unmarkSeen(messageId) {
    if (!messageId) return
    const next = state.data.seen.filter((id) => id !== messageId)
    if (next.length === state.data.seen.length) return
    state.data.seen = next
    await state.save()
  }

  async function sessionExists(sessionID) {
    if (!sessionID) return false
    try {
      // ctx.session.get can be scoped to the current Desktop project, so a
      // valid session in another project looks missing. Use the full catalog
      // that routing decisions are made from instead.
      const catalog = await listSessions()
      return catalog.sessions.some((session) => session.id === sessionID)
    } catch {
      return false
    }
  }

  async function rememberThread(messageId, sessionID, contact) {
    if (!messageId || !sessionID) return
    const id = normalizeMessageId(messageId)
    state.data.threads[id] = sessionID
    state.data.threads[messageId] = sessionID
    // Only the pinned contact may own a session mapping. Loopback self-test
    // mail is addressed to the bridge itself and must not corrupt it.
    if (contact && allowed(contact)) state.data.sessionContacts[sessionID] = contact
    const keys = Object.keys(state.data.threads)
    if (keys.length > 10_000) {
      for (const key of keys.slice(0, keys.length - 10_000)) delete state.data.threads[key]
    }
    await state.save()
  }

  function threadRefs(message) {
    const references = Array.isArray(message.references)
      ? message.references
      : String(message.references || '').split(/\s+/)
    return [message.inReplyTo, ...references].filter(Boolean).map(normalizeMessageId)
  }

  async function threadSession(message) {
    for (const ref of threadRefs(message)) {
      const sessionID = state.data.threads[ref]
      if (sessionID && await sessionExists(sessionID)) return sessionID
    }
    return ''
  }

  /** Give each session a stable short number. Retired numbers are never reused. */
  async function assignSessionAliases(ids) {
    let changed = false
    for (const id of ids) {
      if (!id || Object.prototype.hasOwnProperty.call(state.data.aliases, id)) continue
      state.data.aliases[id] = state.data.nextAlias
      state.data.nextAlias = Number(state.data.nextAlias) + 1
      changed = true
    }
    if (changed) await state.save()
  }

  /** Session inventory shared by the GUI, email commands and the agent tool. */
  async function listSessions() {
    assertLeaseOwner()
    let response
    try {
      // OpenCode 2.5 exposes subagent/child sessions in the same session list;
      // only top-level sessions are selectable as Desktop tabs/sessions.
      response = await ctx.session.list({ limit: 100, order: 'desc', parentID: null })
    } catch {
      response = await ctx.session.list()
    }
    const raw = Array.isArray(response) ? response : (response?.data || [])
    const sessions = raw
      .filter((session) => !String(session?.parentID || session?.parentId || session?.parent_id || '').trim())
      .map((session) => ({
        id: String(session.id || ''),
        title: String(session.title || '(untitled)'),
        projectID: String(session.projectID || ''),
        directory: String(session.location?.directory || ''),
        agent: String(session.agent || ''),
        model: session.model ? `${session.model.providerID}/${session.model.id}` : '',
        created: Number(session.time?.created) || 0,
        updated: Number(session.time?.updated) || 0,
      })).filter((session) => session.id)
    // Seed aliases by creation order so an upgrade cannot hand #1 to whichever
    // session happened to be most recently active.
    const unaliased = sessions
      .filter((session) => !Object.prototype.hasOwnProperty.call(state.data.aliases, session.id))
      .sort((a, b) => a.created - b.created || a.id.localeCompare(b.id))
      .map((session) => session.id)
    await assignSessionAliases(unaliased)
    for (const session of sessions) session.alias = state.data.aliases[session.id]
    const projects = new Map()
    for (const session of sessions) {
      const key = session.projectID || session.directory || 'unknown'
      if (!projects.has(key)) {
        projects.set(key, {
          id: session.projectID || '',
          directory: session.directory || '',
          sessionCount: 0,
          updated: 0,
        })
      }
      const project = projects.get(key)
      project.sessionCount += 1
      project.updated = Math.max(project.updated, session.updated)
    }
    return {
      sessions,
      projects: [...projects.values()].sort((a, b) => b.updated - a.updated),
      boundSessionID: cfg.pinned.contact ? String(state.data.sessions[cfg.pinned.contact] || '') : '',
      emailDisabled: Boolean(cfg.pinned.contact && state.data.sessions[cfg.pinned.contact] === ''),
    }
  }

  async function bindSession(sessionID) {
    assertLeaseOwner()
    const candidate = String(sessionID || '').trim()
    if (!candidate) throw new Error('sessionID is required')
    if (/^(none|off|disable|disabled)$/i.test(candidate)) {
      if (cfg.pinned.contact) {
        state.data.sessions[cfg.pinned.contact] = ''
        delete state.data.watches[cfg.pinned.contact]
      }
      await state.save()
      if (cfg.pinned.contact && allowed(cfg.pinned.contact)) {
        await transmit({
          to: cfg.pinned.contact,
          subject: 'Email bridge disabled',
          headers: ['X-OpenCode-Notice: session-binding'],
          text: [
            'No OpenCode session is bound, so email prompts are ignored.',
            'Bind a session in the Desktop settings, or reply !use <session> to re-enable.',
          ].join('\n'),
        })
      }
      const nextStatus = await getStatus()
      onStatus(nextStatus)
      return nextStatus
    }
    const catalog = await listSessions()
    let resolved = candidate
    let title = candidate
    if (await sessionExists(candidate)) {
      title = catalog.sessions.find((entry) => entry.id === candidate)?.title || candidate
    } else {
      const match = resolveSessionRef(catalog.sessions, candidate, orderedSessions(catalog))
      if (!match) throw new Error(`Unknown session "${candidate}"; use !sessions to list sessions`)
      resolved = match.id
      title = match.title
    }
    if (cfg.pinned.contact) {
      state.data.sessions[cfg.pinned.contact] = resolved
      state.data.sessionContacts[resolved] = cfg.pinned.contact
      await refreshWatchBinding(cfg.pinned.contact, resolved)
    }
    await state.save()
    // An active switch must be visible to the pinned contact. A new thread with
    // a fresh subject marker is the only reliable way Delta Chat will carry it.
    if (cfg.pinned.contact && allowed(cfg.pinned.contact)) {
      await transmit({
        to: cfg.pinned.contact,
        sessionID: resolved,
        subject: `Switched to ${title}`,
        headers: ['X-OpenCode-Notice: session-binding'],
        text: [
          `OpenCode will use "${title}" for this email conversation.`,
          'This is a new thread: replying here continues in that session.',
          'Reply !sessions for the session list, or bind a session in the Desktop UI to switch again.',
        ].join('\n'),
      })
    }
    onStatus(await getStatus())
    return getStatus()
  }

  async function createAndBindSession(title, directory, bindDefault = true) {
    assertLeaseOwner()
    const catalog = await listSessions()
    const args = parseNewSessionArgs(catalog, title, directory || ctx.location.directory)
    if (!args.directory || !await sessionDirectoryExists(catalog, args.directory)) {
      throw new Error(`Unknown project directory "${args.directory}"; use !sessions to list projects`)
    }
    const session = await ctx.session.create({ title: args.title, location: { directory: args.directory } })
    await assignSessionAliases([String(session.id || '')])
    if (cfg.pinned.contact) {
      if (bindDefault) {
        state.data.sessions[cfg.pinned.contact] = session.id
        await refreshWatchBinding(cfg.pinned.contact, session.id)
      }
      state.data.sessionContacts[session.id] = cfg.pinned.contact
    }
    await state.save()
    log(`Created OpenCode session ${session.id} in ${args.directory}`)
    if (bindDefault) onStatus(await getStatus())
    return { status: await getStatus(), sessionID: session.id, title: args.title, directory: args.directory }
  }

  async function sessionDirectoryExists(catalog, directory) {
    const wanted = String(directory || '').trim()
    if (!wanted) return false
    const candidates = [
      ...(catalog.sessions || []).map((session) => session.directory),
      ctx.location.directory,
    ].filter(Boolean)
    for (const candidate of candidates) {
      try {
        if (await realpath(String(candidate)) === await realpath(wanted)) return true
      } catch {
        if (path.resolve(String(candidate)) === path.resolve(wanted)) return true
      }
    }
    return false
  }

  async function getStatus() {
    const peer = cfg.pinned.contact ? state.data.peers[cfg.pinned.contact] : undefined
    let learnedFingerprint = ''
    if (peer?.keydata) {
      try {
        learnedFingerprint = await keyFingerprint(peer.keydata)
      } catch {
        learnedFingerprint = ''
      }
    }
    const sessionID = cfg.pinned.contact ? String(state.data.sessions[cfg.pinned.contact] || '') : ''
    let session = null
    if (sessionID) {
      try {
        session = await ctx.session.get({ sessionID })
      } catch {}
    }
    const handshake = state.data.handshake
    const peerMatchesPin = Boolean(peer?.keydata && learnedFingerprint && learnedFingerprint === cfg.pinned.fingerprint)
    const joinPending = cfg.remote.mode === 'securejoin' && Boolean(cfg.pinned.secureJoin?.auth)
    const lastReceiptAt = Math.max(0, ...Object.values(state.data.sent)
      .map((entry) => Number(entry?.receiptAt) || 0))
    const retryTimes = state.data.outbox
      .map((entry) => Number(entry?.nextAt) || 0)
      .filter((value) => value > 0)
    const openQuestionRecords = Object.values(state.data.questions || {})
      .filter((entry) => entry && !entry.answered && !entry.repliedAt)
    const openQuestions = openQuestionRecords.length
    const stalledAnswers = openQuestionRecords
      .filter((entry) => Boolean(entry.submittedAt) && !entry.completionNotified).length
    return {
      running: started,
      remoteMode: cfg.remote.mode,
      emailDisabled: Boolean(cfg.pinned.contact && state.data.sessions[cfg.pinned.contact] === ''),
      address: cfg.address,
      selfFingerprint,
      pinnedContact: cfg.pinned.contact,
      pinnedFingerprint: cfg.pinned.fingerprint,
      learnedFingerprint,
      established: Boolean(peerMatchesPin && (handshake.established || (!joinPending && cfg.remote.mode === 'autocrypt'))),
      verified: Boolean(handshake.verified && peerMatchesPin),
      handshake: String(handshake.phase || (!joinPending && peerMatchesPin ? 'ready' : 'idle')),
      secureJoin: {
        status: String(handshake.secureJoin?.status || 'idle'),
        address: String(handshake.secureJoin?.address || ''),
        fingerprint: String(handshake.secureJoin?.fingerprint || ''),
        hasAuth: Boolean(cfg.pinned.secureJoin?.auth || handshake.secureJoin?.auth),
        name: String(handshake.secureJoin?.name || cfg.pinned.secureJoin?.name || ''),
        version: String(handshake.secureJoin?.version || cfg.pinned.secureJoin?.version || '3'),
        createdAt: Number(handshake.secureJoin?.createdAt || 0),
      },
      lastError: String(handshake.lastError || ''),
      quarantinedInbound: Object.keys(state.data.quarantine || {}).length,
      lastInboundWarning: String(state.data.meta.lastInboundWarning || ''),
      sessionID,
      sessionTitle: String(session?.title || ''),
      sessionDirectory: String(session?.location?.directory || ''),
      sessionProjectID: String(session?.projectID || ''),
      lastReceiptAt,
      queuedReplies: state.data.outbox.length,
      nextReplyRetryAt: retryTimes.length ? Math.min(...retryTimes) : 0,
      openQuestions,
      stalledAnswers,
      lastQuestionWarning: String(state.data.meta.lastQuestionWarning || ''),
      lastPushMessage: String(state.data.meta.lastPushMessage || ''),
      lastManualFetchMessage: String(state.data.meta.lastManualFetchMessage || ''),
      lastResponsePreview: String(state.data.meta.lastResponsePreview || ''),
      debugMode: debugEnabled,
    }
  }

  async function sessionFor(from) {
    // An explicit empty binding means "disabled": do not create a session.
    if (state.data.sessions[from] === '') return ''
    const existing = String(state.data.sessions[from] || '').trim()
    if (existing && await sessionExists(existing)) {
      state.data.sessions[from] = existing
      state.data.sessionContacts[existing] = from
      await state.save()
      return existing
    }
    const directory = ctx.location.directory
    const session = await ctx.session.create({
      title: `Autocrypt: ${from}`,
      location: { directory },
    })
    await assignSessionAliases([String(session.id || '')])
    state.data.sessions[from] = session.id
    state.data.sessionContacts[session.id] = from
    await state.save()
    log(`Created OpenCode session ${session.id} for ${from} in ${directory}`)
    return session.id
  }

  function contactForSession(sessionID) {
    if (state.data.sessionContacts[sessionID]) return state.data.sessionContacts[sessionID]
    return Object.entries(state.data.sessions).find(([, id]) => id === sessionID)?.[0]
  }

  async function sessionRoot(sessionID) {
    if (sessionID) {
      try {
        const session = await ctx.session.get({ sessionID })
        if (session?.location?.directory) return path.resolve(String(session.location.directory))
      } catch {}
      try {
        // A session in another project is not returned by the project-scoped
        // getter; resolve its real directory from the full catalog instead of
        // treating the current project as its sandbox.
        const response = await ctx.session.list()
        const raw = Array.isArray(response) ? response : (response?.data || [])
        const session = raw.find((entry) => String(entry?.id || '') === String(sessionID))
        const directory = session?.location?.directory
        if (directory) return path.resolve(String(directory))
      } catch {}
    }
    return path.resolve(String(ctx.location.directory || '.'))
  }

  const normalizeCode = (value) => String(value || '').trim().toUpperCase().replace(/^D-/, '')

  /** Keep form events small and stable across the RPC and IPC boundaries. */
  function formFieldView(fields) {
    return (Array.isArray(fields) ? fields : []).map((field, index) => ({
      key: String(field?.key || `q${index}`),
      title: String(field?.title || field?.description || `Question ${index + 1}`),
      description: field?.description ? String(field.description) : '',
      type: String(field?.type || (Array.isArray(field?.options) ? 'select' : 'string')),
      options: (Array.isArray(field?.options) ? field.options : []).map((option, optionIndex) => ({
        value: String(option?.value ?? option?.label ?? optionIndex + 1),
        label: String(option?.label ?? option?.value ?? optionIndex + 1),
        description: option?.description ? String(option.description) : '',
      })),
    }))
  }

  function findPending(collection, from, code) {
    const needle = normalizeCode(code)
    if (!needle) return undefined
    const matches = Object.values(collection).filter((entry) => (
      entry && entry.from === from && normalizeCode(entry.code) === needle
    ))
    // Never guess between colliding codes or accept a raw request-ID prefix.
    return matches.length === 1 ? matches[0] : undefined
  }

  function watchersFor(sessionID) {
    const contacts = new Set()
    for (const [contact, watch] of Object.entries(state.data.watches)) {
      if (watch?.sessionID === sessionID && allowed(contact)) contacts.add(contact)
    }
    return [...contacts]
  }

  function watchRecipients(sessionID, skipContacts = []) {
    const skip = new Set(skipContacts.filter(Boolean))
    return watchersFor(sessionID).filter((contact) => !skip.has(contact))
  }

  async function sendSessionNotice(sessionID, subject, text, kind = 'session-notice', skipContacts = []) {
    if (emailDisabled()) return
    for (const to of watchRecipients(sessionID, skipContacts)) {
      const watch = state.data.watches[to] || {}
      await transmit({
        to,
        sessionID,
        inReplyTo: watch.inReplyTo || undefined,
        subject: watch.subject || subject,
        headers: [`X-OpenCode-Notice: ${kind}`],
        text,
      })
    }
  }

  /** New assistant text since the last mailed watch result for one session. */
  async function freshWatchResult(sessionID) {
    let messages = []
    try {
      messages = (await ctx.session.context({ sessionID })) || []
    } catch {
      return { text: '', ids: [] }
    }
    const announced = watchAnnounced.get(sessionID) || new Set()
    const fresh = messages.filter((entry) => (
      entry?.type === 'assistant' && !entry.error && !announced.has(entry.id)
    ))
    const withText = fresh.map((entry) => ({
      id: entry.id,
      text: (entry.content || [])
        .filter((part) => part?.type === 'text')
        .map((part) => part.text)
        .join('\n\n')
        .trim(),
    })).filter((entry) => entry.text)
    return {
      text: withText.map((entry) => entry.text).join('\n\n').trim(),
      ids: withText.map((entry) => entry.id),
    }
  }

  function markWatchResult(sessionID, ids) {
    const announced = watchAnnounced.get(sessionID) || new Set()
    for (const id of ids) if (id) announced.add(id)
    pruneSet(announced)
    pruneMap(watchAnnounced)
    watchAnnounced.set(sessionID, announced)
  }

  /** Existing history is not "new" output for a freshly started watch. */
  async function baselineWatch(sessionID) {
    if (!sessionID) return
    try {
      const messages = (await ctx.session.context({ sessionID })) || []
      markWatchResult(sessionID, messages
        .filter((entry) => entry?.type === 'assistant' && !entry.error)
        .map((entry) => entry.id))
    } catch {}
  }

  /** Keep an existing watch pointed at the session the contact switched to. */
  async function refreshWatchBinding(contact, sessionID) {
    if (!contact || !sessionID) return false
    const watch = state.data.watches[contact]
    if (!watch || watch.sessionID === sessionID) return false
    // The old thread belongs to the previous session; start fresh from the
    // new session's existing history instead of replaying old output.
    state.data.watches[contact] = { sessionID, at: Date.now() }
    await baselineWatch(sessionID)
    return true
  }

  async function handlePermissionAsked(data = {}) {
    if (emailDisabled()) return
    const requestID = String(data.id || data.requestID || '')
    if (!requestID || announcedDecisions.has(requestID) || state.data.pending[requestID]) return
    const sessionID = String(data.sessionID || '')
    const to = contactForSession(sessionID) || cfg.pinned.contact
    if (!to || !allowed(to)) return
    announcedDecisions.add(requestID)
    pruneSet(announcedDecisions)
    const resources = Array.isArray(data.resources) ? data.resources.map(String) : []
    const risk = classifyPermission(data.action, resources, await sessionRoot(sessionID))
    const code = decisionCode(requestID)
    const options = Array.isArray(data.save) && data.save.length
      ? ['once', 'always', 'reject']
      : ['once', 'reject']
    pruneRecords(state.data.pending)
    state.data.pending[requestID] = {
      requestID,
      code,
      sessionID,
      from: to,
      action: String(data.action || ''),
      resources,
      risk,
      options,
      createdAt: Date.now(),
      answered: false,
    }
    await state.save()
    try {
      await transmit({
        to,
        sessionID,
        subject: `Decision needed: ${data.action || 'permission'}`,
        headers: [`X-OpenCode-Decision: ${code}`],
        text: formatDecisionRequest({
          code,
          action: data.action,
          resources,
          risk,
          enabled: Boolean(cfg.remote.decisions),
          canAnswer: Boolean(cfg.remote.decisions) && (risk.level !== 'high' || cfg.remote.highRiskDecisions),
          highRiskAllowed: Boolean(cfg.remote.highRiskDecisions),
          options,
          sessionID,
        }),
      })
    } catch (error) {
      log(`Could not send decision mail: ${error.message}`)
    }
  }

  async function handlePermissionReplied(data = {}) {
    const requestID = String(data.requestID || data.id || '')
    const pending = state.data.pending[requestID]
    if (!pending || pending.answered) return
    pending.answered = true
    pending.repliedAt = Date.now()
    await state.save()
  }

  async function handleFormCreated(data = {}) {
    if (emailDisabled()) return
    const form = data.form || {}
    const formID = String(form.id || '')
    if (!formID || announcingQuestions.has(formID) || state.data.questions[formID]) return
    if (String(form.metadata?.kind || '') !== 'question') return
    if (!cfg.remote.questions) return
    const sessionID = String(form.sessionID || '')
    const to = contactForSession(sessionID) || cfg.pinned.contact
    if (!to || !allowed(to)) return
    announcingQuestions.add(formID)
    try {
      const fields = formFieldView(form.fields)
      const code = decisionCode(formID)
      pruneRecords(state.data.questions)
      state.data.questions[formID] = {
        formID,
        code,
        sessionID,
        from: to,
        title: String(form.title || 'Questions'),
        fields,
        createdAt: Date.now(),
        answered: false,
      }
      await state.save()
      try {
        await onQuestion({
          formID,
          code,
          sessionID,
          title: state.data.questions[formID].title,
          fields: state.data.questions[formID].fields,
        })
      } catch (error) {
        log(`Could not notify the GUI about a question: ${error.message}`)
      }
      try {
        await transmit({
          to,
          sessionID,
          subject: `Question: ${form.title || 'OpenCode'}`,
          headers: [`X-OpenCode-Question: ${code}`],
          text: formatQuestionRequest({ code, title: form.title, fields, sessionID }),
        })
      } catch (error) {
        log(`Could not send question mail: ${error.message}`)
      }
    } finally {
      announcingQuestions.delete(formID)
    }
  }

  function clearQuestionReplyTimer(formID) {
    const timer = questionReplyTimers.get(formID)
    if (!timer) return
    clearTimeout(timer)
    questionReplyTimers.delete(formID)
  }

  function scheduleQuestionReplyTimeout(pending, submittedAt) {
    clearQuestionReplyTimer(pending.formID)
    const timer = setTimeout(() => {
      questionReplyTimers.delete(pending.formID)
      void expireQuestionReply(pending.formID, submittedAt).catch((error) => {
        log(`Question reply timeout check failed: ${error.message}`)
      })
    }, questionReplyTimeoutMs)
    timer.unref?.()
    questionReplyTimers.set(pending.formID, timer)
  }

  async function currentFormStatus(pending) {
    if (typeof ctx.session?.form?.get !== 'function') return ''
    try {
      const detail = await ctx.session.form.get({
        sessionID: pending.sessionID,
        formID: pending.formID,
      })
      return String(detail?.state?.status || detail?.status || '')
    } catch {
      return ''
    }
  }

  async function expireQuestionReply(formID, submittedAt) {
    if (retired || controller.signal.aborted) return
    const pending = state.data.questions[formID]
    if (!pending || pending.submittedAt !== submittedAt || pending.completionNotified || pending.answered || pending.repliedAt) return
    // Some hosts complete the form without delivering a confirmation event or
    // RPC report. Check the form directly before declaring the answer stalled.
    const formStatus = await currentFormStatus(pending)
    if (formStatus === 'answered') {
      await confirmQuestionReply({ formID, ok: true })
      return
    }
    if (formStatus === 'cancelled') {
      await handleFormSettled({ id: formID }, 'form.cancelled')
      return
    }
    const warning = `Question ${pending.code}: answer was accepted for delivery but not confirmed within ${Math.max(1, Math.round(questionReplyTimeoutMs / 1000))} seconds.`
    pending.submittedAt = 0
    pending.lastAnswer = []
    state.data.meta.lastQuestionWarning = warning
    await state.save()
    await transmit({
      to: pending.from,
      sessionID: pending.sessionID,
      subject: `Re: Question: ${pending.title}`,
      headers: ['X-OpenCode-Command: error'],
      text: [
        `The desktop did not confirm answer ${pending.code} within ${Math.max(1, Math.round(questionReplyTimeoutMs / 1000))} seconds.`,
        'The session may still be waiting.',
        `Retry with: !answer ${pending.code} <choice>`,
      ].join('\n'),
    })
  }

  async function handleFormSettled(data = {}, type = '') {
    const formID = String(data.id || data.formID || '')
    clearQuestionReplyTimer(formID)
    const pending = state.data.questions[formID]
    if (!pending || pending.answered) return
    const submitted = Boolean(pending.submittedAt) && !pending.completionNotified
    pending.answered = true
    pending.repliedAt = Date.now()
    if (type === 'form.cancelled') {
      pending.submittedAt = 0
      pending.completionNotified = true
      if (submitted) {
        state.data.meta.lastQuestionWarning = `Question ${pending.code}: the form was cancelled before the email answer could be applied.`
      }
      await state.save()
      if (submitted) {
        try {
          await transmit({
            to: pending.from,
            sessionID: pending.sessionID,
            subject: `Re: Question: ${pending.title}`,
            headers: ['X-OpenCode-Command: error'],
            text: `Question ${pending.code} was cancelled before the email answer could be applied. Ask the session to raise the question again.`,
          })
        } catch (error) {
          log(`Could not send question cancellation mail: ${error.message}`)
        }
      }
      return
    }
    if (submitted) {
      pending.submittedAt = 0
      pending.completionNotified = true
      if (String(state.data.meta.lastQuestionWarning || '').startsWith(`Question ${pending.code}:`)) {
        delete state.data.meta.lastQuestionWarning
      }
      await state.save()
      try {
        await transmit({
          to: pending.from,
          sessionID: pending.sessionID,
          subject: `Re: Question: ${pending.title}`,
          headers: ['X-OpenCode-Command: question-answered'],
          text: `Question ${pending.code} was completed. The session can continue.`,
        })
      } catch (error) {
        log(`Could not send question completion mail: ${error.message}`)
      }
      return
    }
    await state.save()
  }

  function watchEventKind(event) {
    if (event.type === 'session.execution.succeeded') return 'success'
    if (event.type === 'session.execution.failed' || event.type === 'session.step.failed') return 'failure'
    if (event.type === 'session.idle') return 'idle'
    if (event.type === 'session.status' && event.data?.status?.type === 'idle') return 'idle'
    return ''
  }

  function watchKindRank(kind) {
    if (kind === 'failure') return 3
    if (kind === 'success') return 2
    if (kind === 'idle') return 1
    return 0
  }

  function scheduleWatchRecheck(sessionID, event) {
    if (retired || controller.signal.aborted || event.__watchRechecked || watchRechecks.has(sessionID)) return
    const skipContacts = event.__watchSkipContacts || []
    const retry = { ...event, __watchRechecked: true, __watchSkipContacts: skipContacts }
    const timer = setTimeout(() => {
      watchRechecks.delete(sessionID)
      void sendWatchNotice(sessionID, retry, skipContacts).catch((error) => log(`Watch recheck failed: ${error.message}`))
    }, WATCH_RECHECK_MS)
    timer.unref?.()
    watchRechecks.set(sessionID, timer)
  }

  /**
   * Send one watch notice. Results found while the assistant message is still
   * committing are rechecked once instead of being replaced by a generic mail.
   */
  async function sendWatchNotice(sessionID, event, skipContacts = []) {
    if (retired || controller.signal.aborted) return
    const kind = watchEventKind(event)
    if (!kind) return
    const data = event.data || {}
    let subject = ''
    let text = ''
    let noticeKind = 'session-notice'
    let resultIDs = []
    if (kind === 'idle' || kind === 'success') {
      const result = await freshWatchResult(sessionID)
      resultIDs = result.ids
      text = result.text
      if (!text) {
        if (watchRecipients(sessionID, skipContacts).length) {
          debug('watch', 'recheck', `session=${sessionID} kind=${kind} reason=no-committed-text`)
          scheduleWatchRecheck(sessionID, { ...event, __watchSkipContacts: skipContacts })
        }
        return
      }
    }
    if (kind === 'failure') {
      const last = Number(lastWatchNotify.get(sessionID) || 0)
      if (Date.now() - last < 30_000) return
      const error = data.error?.message || data.error || 'unknown error'
      subject = `Session failed: ${sessionID}`
      text = `Session ${sessionID} failed: ${error}`
      noticeKind = 'failure'
    } else if (kind === 'idle') {
      subject = `Session idle: ${sessionID}`
      noticeKind = 'idle'
    } else {
      subject = `Session finished: ${sessionID}`
      noticeKind = 'success'
    }
    if (!watchRecipients(sessionID, skipContacts).length) {
      debug('watch', 'skipped', `session=${sessionID} kind=${kind} reason=no-recipients`)
      return
    }
    if (resultIDs.length) markWatchResult(sessionID, resultIDs)
    if (kind === 'failure') {
      pruneMap(lastWatchNotify)
      lastWatchNotify.set(sessionID, Date.now())
    }
    debug('watch', 'send', `session=${sessionID} kind=${kind} textChars=${text.length} recipients=${watchRecipients(sessionID, skipContacts).join(',')}`)
    await sendSessionNotice(sessionID, subject, text, noticeKind, skipContacts)
  }

  /** Events that arrive mid-run are delivered after the terminal answer mail. */
  async function flushPendingWatch(sessionID, skipContacts = []) {
    const event = pendingWatch.get(sessionID)
    if (!event) return
    pendingWatch.delete(sessionID)
    if (retired || controller.signal.aborted) return
    try {
      await sendWatchNotice(sessionID, event, skipContacts)
    } catch (error) {
      log(`Could not send watch notice: ${error.message}`)
    }
  }

  async function handleSessionEvent(event) {
    if (emailDisabled()) return
    const data = event.data || {}
    const sessionID = String(data.sessionID || '')
    if (!sessionID || retired || controller.signal.aborted) return
    if (event.type === 'session.status') {
      pruneMap(sessionStatus)
      sessionStatus.set(sessionID, String(data.status?.type || 'idle'))
    } else if (event.type === 'session.idle') {
      pruneMap(sessionStatus)
      sessionStatus.set(sessionID, 'idle')
    } else if (event.type === 'session.execution.succeeded' || event.type === 'session.execution.failed') {
      sessionStatus.set(sessionID, 'idle')
    }
    const kind = watchEventKind(event)
    debug('event', 'session', `type=${event.type} session=${sessionID} kind=${kind || '(none)'} status=${sessionStatus.get(sessionID) || ''}`)
    if (!cfg.remote.watch) return
    if (!kind) return
    if (inFlight.has(sessionID)) {
      const previous = pendingWatch.get(sessionID)
      if (!previous || watchKindRank(kind) >= watchKindRank(watchEventKind(previous))) {
        pendingWatch.set(sessionID, event)
      }
      debug('watch', 'deferred', `session=${sessionID} kind=${kind} reason=prompt-in-flight`)
      return
    }
    await sendWatchNotice(sessionID, event)
  }

  /** Drop only the text already mailed, even if streamed deltas were reformatted. */
  function unreportedRemainder(finalText, mailedText) {
    const final = String(finalText || '')
    const mailed = String(mailedText || '')
    let shared = 0
    while (shared < final.length && shared < mailed.length && final[shared] === mailed[shared]) shared += 1
    return final.slice(shared).trim()
  }

  function activePrompts(sessionID) {
    return progress.get(sessionID) || []
  }

  /** The newest prompt whose acceptance allows streamed deltas to be routed. */
  function progressSink(sessionID) {
    const list = activePrompts(sessionID)
    for (let i = list.length - 1; i >= 0; i -= 1) {
      if (list[i]?.acceptDeltas !== false) return list[i]
    }
    return null
  }

  function progressInterval() {
    const configured = Number(cfg.remote.progressIntervalMs)
    return Number.isFinite(configured) && configured >= 0 ? configured : 20_000
  }

  function registerProgress(active) {
    const list = activePrompts(active.sessionID).slice()
    list.push(active)
    progress.set(active.sessionID, list)
    startProgressTimer(active)
  }

  function unregisterProgress(active) {
    if (!active) return
    if (active.timer) {
      clearInterval(active.timer)
      active.timer = null
    }
    const list = activePrompts(active.sessionID)
    if (!list.includes(active)) return
    const next = list.filter((entry) => entry !== active)
    if (next.length) progress.set(active.sessionID, next)
    else progress.delete(active.sessionID)
  }

  /** Periodic working status covers long tool calls and reasoning-only steps. */
  function startProgressTimer(active) {
    if (active.sendProgress === false) return
    const interval = progressInterval()
    if (!Number.isFinite(interval) || interval <= 0) return
    active.timer = setInterval(() => {
      if (retired || controller.signal.aborted) return
      if (progressSink(active.sessionID) !== active) return
      if (active.sendProgress === false || active.sending || active.acceptDeltas === false) return
      if (!active.activity) active.activity = 'Still working…'
      void maybeSendProgress(active, { activityOnly: true }).catch((error) => {
        debug('progress', 'failed', `session=${active.sessionID} error=${error?.message || error}`)
      })
    }, Math.max(1000, Math.min(interval, 60_000)))
    active.timer.unref?.()
  }

  function handleInboxDelivered(data = {}) {
    const sessionID = String(data.sessionID || '')
    const inboxID = String(data.inboxID || '')
    if (!sessionID || !inboxID) return
    deliveredInboxes.add(inboxID)
    pruneSet(deliveredInboxes)
    for (const active of activePrompts(sessionID)) {
      if (active.promptId === inboxID || active.userMessageID === inboxID) {
        active.awaitingDelivery = false
        active.acceptDeltas = true
        debug('event', 'inbox-delivered', `session=${sessionID} inboxID=${inboxID}`)
      }
    }
  }

  function progressActivityLabel(event) {
    const data = event.data || {}
    switch (event.type) {
      case 'session.tool.called': {
        const raw = data.name || data.tool || data.native?.name || data.native?.tool || ''
        const name = String(raw).replace(/[\s\x00-\x1f\x7f]+/g, ' ').trim().slice(0, 60)
        return name ? `Running tool ${name}…` : 'Running a tool…'
      }
      case 'session.tool.success': return 'Tool call completed.'
      case 'session.tool.failed': return 'Tool call failed; continuing…'
      case 'session.step.started': return 'Starting the next step…'
      case 'session.step.ended': return 'Step completed.'
      case 'session.execution.started': return 'Starting work…'
      case 'session.reasoning.delta': return 'Thinking…'
      default: return ''
    }
  }

  async function handleProgressActivity(event) {
    if (emailDisabled()) return
    const data = event.data || {}
    const sessionID = String(data.sessionID || '')
    const label = progressActivityLabel(event)
    const active = progressSink(sessionID)
    if (!active || !label) return
    if (active.acceptDeltas === false || active.sendProgress === false) return
    const changed = active.activity !== label
    if (active.lastActivityLabel !== label) {
      active.lastActivityLabel = label
      debug('event', 'activity', `type=${event.type} session=${sessionID} label=${label}`)
    }
    active.activity = label
    // Reasoning deltas can be very frequent; only the interval timer or a
    // label transition needs to consider a mail.
    if (!changed) return
    await maybeSendProgress(active)
  }

  /** Send throttled answer text or a short activity status for the active run. */
  async function maybeSendProgress(active, { activityOnly = false } = {}) {
    if (!active || active.sendProgress === false || active.acceptDeltas === false || active.sending) return
    if (progressSink(active.sessionID) !== active) return
    const interval = progressInterval()
    const now = Date.now()
    const elapsed = now - active.lastSentAt
    if (elapsed < interval) {
      debug('progress', 'throttled', `session=${active.sessionID} elapsedMs=${elapsed} intervalMs=${interval}`)
      return
    }
    const cut = active.text.length
    const chunk = active.text.slice(active.sentLength, cut).trim()
    let progressText = ''
    let sentText = false
    if (chunk) {
      progressText = chunk
      sentText = true
    } else if (active.activity) {
      progressText = active.activity
    } else if (activityOnly) {
      progressText = 'Still working…'
    }
    if (!progressText) return
    active.sending = true
    try {
      debug(
        'progress',
        'sending',
        `session=${active.sessionID} kind=${sentText ? 'text' : 'activity'} chars=${progressText.length} `
          + `total=${cut} preview="${responsePreview(progressText, 120)}"`,
      )
      const progressHeaders = ['X-OpenCode-Notice: progress']
      if (active.debugSelfTest) progressHeaders.push(`X-OpenCode-Debug-Progress: ${active.debugSelfTest}`)
      await transmit({
        to: active.from,
        sessionID: active.sessionID,
        inReplyTo: active.inReplyTo,
        subject: active.subject,
        headers: progressHeaders,
        text: `[Working on ${active.sessionID}…]\n\n${progressText}`,
        allowSelf: Boolean(active.allowSelf),
        peerKey: active.allowSelf ? active.peerKey : '',
      })
      if (sentText) active.sentLength = cut
      active.activity = ''
      active.lastSentAt = Date.now()
      active.sentWorking = true
      debug(
        'progress',
        'sent',
        `session=${active.sessionID} kind=${sentText ? 'text' : 'activity'} chars=${progressText.length} `
          + `sentTotal=${active.sentLength}`,
      )
    } catch (error) {
      debug('progress', 'failed', `session=${active.sessionID} error=${error?.message || error}`)
      throw error
    } finally {
      active.sending = false
    }
  }

  async function handleProgressEvent(event) {
    if (emailDisabled()) return
    const data = event.data || {}
    const sessionID = String(data.sessionID || '')
    const active = progressSink(sessionID)
    if (!active || String(data.field || 'text') !== 'text') {
      if (sessionID && !deltaIgnoredLogged.has(sessionID)) {
        deltaIgnoredLogged.add(sessionID)
        pruneSet(deltaIgnoredLogged)
        const waiting = activePrompts(sessionID).some((entry) => entry.acceptDeltas === false)
        const reason = waiting ? 'awaiting-queued-delivery' : (active ? 'non-text-field' : 'no-active-prompt-buffer')
        debug('event', 'delta-ignored', `session=${sessionID} reason=${reason}`)
      }
      return
    }
    // Deltas are ephemeral and may be emitted before prompt() resolves. The
    // per-run buffer is installed before prompt(), so only the message-ID
    // guard is needed to reject echoes of the inbound user message.
    const assistantMessageID = String(data.assistantMessageID || '')
    if (assistantMessageID && assistantMessageID === active.userMessageID) {
      debug('event', 'delta-user-echo', `session=${sessionID} assistantMessageID=${assistantMessageID}`)
      return
    }
    const delta = String(data.delta || '')
    if (!delta) return
    active.text += delta
    // Aggregate high-frequency deltas so streaming cannot flush the ring
    // buffer or flood the live viewer.
    const deltaLog = deltaDebug.get(sessionID) || { at: 0, count: 0, chars: 0, preview: '' }
    deltaLog.count += 1
    deltaLog.chars += delta.length
    if (!deltaLog.preview) deltaLog.preview = delta
    const nowDelta = Date.now()
    if (!deltaLog.at || nowDelta - deltaLog.at >= 500) {
      debug(
        'event',
        'delta-buffered',
        `session=${sessionID} deltas=${deltaLog.count} +chars=${deltaLog.chars} total=${active.text.length} sent=${active.sentLength} `
          + `progress=${active.sendProgress !== false} sending=${Boolean(active.sending)} preview="${responsePreview(deltaLog.preview, 80)}"`,
      )
      deltaLog.at = nowDelta
      deltaLog.count = 0
      deltaLog.chars = 0
      deltaLog.preview = ''
    }
    pruneMap(deltaDebug)
    deltaDebug.set(sessionID, deltaLog)
    // With progressive mail disabled the buffer still feeds the final mail,
    // but no working mail is emitted.
    if (active.sendProgress === false || active.sending) return
    await maybeSendProgress(active)
  }

  async function handleEvent(event) {
    if (retired || controller.signal.aborted) return
    const data = event.data || {}
    if (event.type !== 'session.text.delta' && event.type !== 'session.reasoning.delta') {
      debug('event', 'received', `type=${event.type} session=${data.sessionID || ''}`)
    }
    switch (event.type) {
      case 'permission.asked': return handlePermissionAsked(data)
      case 'permission.replied': return handlePermissionReplied(data)
      case 'form.created': return handleFormCreated(data)
      case 'form.replied': return handleFormSettled(data, 'form.replied')
      case 'form.cancelled': return handleFormSettled(data, 'form.cancelled')
      case 'session.inbox.delivered': return handleInboxDelivered(data)
      case 'session.text.delta': return handleProgressEvent(event)
      case 'session.reasoning.delta':
      case 'session.tool.called':
      case 'session.tool.success':
      case 'session.tool.failed':
      case 'session.step.started':
      case 'session.step.ended':
      case 'session.execution.started': return handleProgressActivity(event)
      case 'session.status':
      case 'session.idle':
      case 'session.execution.succeeded':
      case 'session.execution.failed':
      case 'session.step.failed': return handleSessionEvent(event)
      default: return undefined
    }
  }

  function startEvents() {
    if (!ctx.event?.subscribe || typeof ctx.event.subscribe !== 'function') {
      debug('events', 'unavailable', 'ctx.event.subscribe is not provided by this host')
      return
    }
    eventsTask = (async () => {
      let eventQueue = Promise.resolve()
      debug('events', 'subscribe', `types=${BRIDGE_WATCH_EVENTS.join(',')}`)
      for await (const event of ctx.event.subscribe({ types: BRIDGE_WATCH_EVENTS, signal: controller.signal })) {
        const run = eventQueue
          .then(() => handleEvent(event))
          .catch((error) => {
            debug('events', 'handler-error', `type=${event.type} error=${error?.message || error}`)
            log(`Event ${event.type} failed: ${error.message}`)
          })
        eventQueue = run
        track(run)
      }
      debug('events', 'stream-ended', 'subscription closed')
    })()
    track(eventsTask).catch((error) => {
      if (!controller.signal.aborted) {
        debug('events', 'subscription-error', error?.message || String(error))
        log(`Event subscription stopped: ${error.message}`)
      }
    })
  }

  async function learnPeer(from, autocrypt) {
    if (!autocrypt) {
      debug('trust', 'learn-peer', `from=${from} result=no-autocrypt-header`)
      return { learned: false, establishedNow: false }
    }
    if (cfg.pinned.fingerprint) {
      const fingerprint = await keyFingerprint(autocrypt.keydata)
      if (fingerprint !== cfg.pinned.fingerprint) {
        debug('trust', 'learn-peer-reject', `from=${from} fingerprint=${fingerprint} pinned=${cfg.pinned.fingerprint}`)
        log(`Ignoring Autocrypt key for ${from}: fingerprint ${fingerprint} does not match pinned fingerprint`)
        await setHandshake({ lastError: `Autocrypt fingerprint ${fingerprint} did not match the pinned fingerprint` })
        return { learned: false, establishedNow: false }
      }
    }
    const existing = state.data.peers[from]
    const learned = !existing || existing.keydata !== autocrypt.keydata
    const refreshed = Boolean(existing && existing.keydata !== autocrypt.keydata)
    if (learned) {
      state.data.peers[from] = {
        keydata: autocrypt.keydata,
        preferEncrypt: autocrypt.preferEncrypt,
        seenAt: Date.now(),
        autocrypt: true,
      }
      await state.save()
      debug('trust', 'learn-peer', `from=${from} learned=true refreshed=${refreshed} preferEncrypt=${Boolean(autocrypt.preferEncrypt)}`)
      log(`${refreshed ? 'Refreshed' : 'Learned'} Autocrypt key for ${from} (${autocrypt.preferEncrypt ? 'mutual' : 'nopreference'})`)
    } else {
      debug('trust', 'learn-peer', `from=${from} learned=false key-unchanged`)
    }
    const establishedNow = !state.data.handshake.established
    if (establishedNow) {
      // Learning a key that matches the pin establishes encrypted contact, but
      // it is not SecureJoin verification. `verified` stays reserved for the
      // Signed, encrypted vc-contact-confirm step.
      await setHandshake({
        phase: 'established',
        established: true,
        verified: false,
        lastError: '',
      })
    } else if (learned) {
      onStatus(await getStatus())
    }
    return { learned, establishedNow }
  }

  /** Import signed/encrypted Autocrypt-Gossip keys for pinned/allowed contacts. */
  async function learnGossip(from, values, directAutocrypt) {
    if (!values?.length) return
    for (const entry of parseAutocryptGossipHeaders(values)) {
      if (!entry?.addr || !entry.keydata || !allowed(entry.addr)) continue
      // The sender's direct Autocrypt header is authoritative for the sender.
      if (entry.addr === from && directAutocrypt?.keydata && entry.keydata !== directAutocrypt.keydata) continue
      const existing = state.data.peers[entry.addr]
      if (existing?.keydata === entry.keydata) continue
      if (cfg.pinned.fingerprint && entry.addr === cfg.pinned.contact) {
        try {
          await validatePeerKeyUpdate(entry.keydata, cfg.pinned.fingerprint)
        } catch (error) {
          debug('trust', 'gossip-rejected', `addr=${entry.addr} reason=${error.message}`)
          continue
        }
      } else {
        try {
          await validatePublicKey(entry.keydata)
        } catch {
          continue
        }
      }
      state.data.peers[entry.addr] = {
        keydata: entry.keydata,
        preferEncrypt: false,
        seenAt: Date.now(),
        autocrypt: true,
        gossip: true,
      }
      await state.save()
      debug('trust', 'gossip-learn', `addr=${entry.addr} by=${from}`)
      log(`Learned Autocrypt-Gossip key for ${entry.addr}`)
    }
  }

  async function firstUsableEncryptionKey(...candidates) {
    for (const candidate of candidates) {
      if (await hasUsableEncryptionKey(candidate)) return candidate
    }
    return ''
  }

  async function protect(inner, to, encrypt = true, explicitPeerKey = '') {
    let body = inner.body
    let contentType = inner.contentType
    if (!encrypt) return { body, contentType }
    const peerKey = explicitPeerKey
      || await firstUsableEncryptionKey(state.data.peers[to]?.keydata, cfg.pinned.keyB64)
    // Only an explicit bootstrap request may be cleartext. Replies, commands,
    // receipts and file sends fail closed when no trusted key is available.
    if (!peerKey) {
      throw new Error(`No trusted OpenPGP key for ${to}; refusing to send unencrypted mail`)
    }
    try {
      const armored = await encryptMimeImpl(inner.entity, identity, [peerKey])
      const pgp = buildPgpMime(armored)
      body = pgp.body
      contentType = pgp.contentType
    } catch (error) {
      // Never silently downgrade a reply that was meant to be encrypted.
      throw new Error(`Could not encrypt for ${to}: ${error.message}`)
    }
    return { body, contentType }
  }

  async function rememberSent(messageId, to, sessionID, subject) {
    const id = normalizeMessageId(messageId)
    if (!id) return
    state.data.sent[id] = {
      messageID: id,
      to,
      sessionID,
      subject,
      sentAt: Date.now(),
      receiptAt: 0,
    }
    const keys = Object.keys(state.data.sent)
    if (keys.length > 2_000) {
      for (const key of keys.slice(0, keys.length - 2_000)) delete state.data.sent[key]
    }
    await state.save()
  }

  function pruneOutbox() {
    const now = Date.now()
    state.data.outbox = state.data.outbox.filter((entry) => (
      entry && Number(entry.createdAt || 0) > 0 && now - Number(entry.createdAt) <= OUTBOX_TTL_MS
    ))
    let bytes = state.data.outbox.reduce((total, entry) => total + String(entry.raw || '').length, 0)
    while (state.data.outbox.length > OUTBOX_LIMIT || bytes > OUTBOX_BYTES_LIMIT) {
      const dropped = state.data.outbox.shift()
      if (!dropped) break
      bytes -= String(dropped.raw || '').length
      log(`Dropped an old queued reply (outbox size limit reached)`)
    }
  }

  async function queueReply({ raw, to, messageId, sessionID, subject, encrypted, error, allowSelf = false }) {
    const createdAt = Date.now()
    const entry = {
      id: randomUUID(),
      to: String(to || ''),
      raw: Buffer.from(raw).toString('base64'),
      messageId: String(messageId || ''),
      sessionID: String(sessionID || ''),
      subject: String(subject || ''),
      encrypted: Boolean(encrypted),
      allowSelf: Boolean(allowSelf && String(to || '').toLowerCase() === cfg.address),
      attempts: 0,
      nextAt: createdAt + OUTBOX_BASE_DELAY_MS,
      lastError: String(error?.message || error || 'SMTP error').slice(0, 500),
      createdAt,
    }
    state.data.outbox.push(entry)
    pruneOutbox()
    await state.save()
    debug('outbound', 'queued-retry', `to=${entry.to} messageId=${entry.messageId} error=${entry.lastError}`)
    log(`Queued reply to ${entry.to} for retry (${entry.lastError})`)
  }

  async function flushOutbox(force = false) {
    if ((leaseAttempted && !leaseHeld) || flushingOutbox || retired || controller.signal.aborted) return
    flushingOutbox = true
    try {
      pruneOutbox()
      const now = Date.now()
      const due = state.data.outbox.filter((entry) => entry && (force || Number(entry.nextAt || 0) <= now))
      if (!due.length) return
      for (const entry of due) {
        if (controller.signal.aborted) break
        if (!state.data.outbox.some((candidate) => candidate?.id === entry.id)) continue
        if (!force && Number(entry.nextAt || 0) > Date.now()) continue
        // Only the currently pinned contact may receive a retried message, and
        // cleartext bootstrap mail must not outlive a newly learned peer key.
        const staleCleartext = entry.encrypted !== true
          && (cfg.pinned.requireEncrypted
            || Boolean(state.data.peers[entry.to]?.keydata)
            || (cfg.remote.mode === 'securejoin' && state.data.handshake.secureJoin?.verified))
        const allowedRetry = entry.to === cfg.pinned.contact
          || (entry.allowSelf && entry.to === cfg.address && debugEnabled)
        if (!allowedRetry || staleCleartext) {
          state.data.outbox = state.data.outbox.filter((candidate) => candidate?.id !== entry.id)
          debug('outbound', 'discard-stale', `to=${entry.to} messageId=${entry.messageId}`)
          log(`Discarded stale queued reply to ${entry.to}`)
          continue
        }
        try {
          await sender.send(Buffer.from(String(entry.raw || ''), 'base64'), String(entry.to || ''))
          state.data.outbox = state.data.outbox.filter((candidate) => candidate?.id !== entry.id)
          debug('outbound', 'retry-sent', `to=${entry.to} messageId=${entry.messageId} attempts=${entry.attempts || 0}`)
          try {
            await rememberSent(entry.messageId, entry.to, entry.sessionID, entry.subject)
            if (entry.sessionID && entry.to !== cfg.address) {
              await rememberThread(entry.messageId, entry.sessionID, entry.to)
            }
          } catch (error) {
            log(`Could not record retried reply to ${entry.to}: ${error.message}`)
          }
          log(`Retried reply to ${entry.to}${entry.sessionID ? ` [session:${entry.sessionID}]` : ''}`)
        } catch (error) {
          entry.attempts = Number(entry.attempts || 0) + 1
          entry.lastError = String(error?.message || error || 'SMTP error').slice(0, 500)
          const backoff = Math.min(OUTBOX_MAX_DELAY_MS, OUTBOX_BASE_DELAY_MS * 2 ** Math.min(entry.attempts - 1, 6))
          entry.nextAt = Date.now() + backoff
          debug('outbound', 'retry-failed', `to=${entry.to} attempt=${entry.attempts} error=${entry.lastError}`)
          log(`Queued reply retry ${entry.attempts} to ${entry.to} failed: ${entry.lastError}`)
        }
      }
      await state.save()
    } finally {
      flushingOutbox = false
    }
  }

  function startOutbox() {
    if (outboxTimer) return
    controller.signal.addEventListener('abort', () => {
      if (outboxTimer) clearInterval(outboxTimer)
      outboxTimer = null
    }, { once: true })
    outboxTimer = setInterval(() => {
      track(flushOutbox()).catch((error) => log(`Outbox flush failed: ${error.message}`))
    }, OUTBOX_INTERVAL_MS)
    outboxTimer.unref?.()
    track(flushOutbox()).catch((error) => log(`Outbox flush failed: ${error.message}`))
  }

  async function transmit({
    to,
    text,
    attachments = [],
    inReplyTo,
    subject,
    headers = [],
    encrypt = true,
    sessionID = '',
    allowSelf = false,
    peerKey = '',
  }) {
    if (retired || controller.signal.aborted) throw new Error('Bridge is stopping')
    assertLeaseOwner()
    to = String(to || '').trim().toLowerCase()
    const selfRecipient = Boolean(allowSelf && to === cfg.address)
    if (!to || (!allowed(to) && !selfRecipient)) {
      throw new Error('Refusing to send mail to a non-pinned recipient')
    }
    const domain = cfg.address.split('@')[1] || 'localhost'
    const messageId = `${Date.now()}.${randomUUID()}@${domain}`
    const date = new Date().toUTCString()
    const outerDate = randomizedOuterDate()
    const baseSubject = subject || (inReplyTo ? `Re: Message from ${cfg.displayName}` : `Message from ${cfg.displayName}`)
    const finalSubject = withSessionSubject(baseSubject, sessionID)
    const subjectHeader = encodeHeader(safeHeaderValue(finalSubject, 1000))
    const replyId = headerMessageId(inReplyTo)
    const receiptHeaders = encrypt && cfg.remote?.readReceipts !== false
      ? [
        // RFC 8098 for ordinary mail clients; Delta Chat reads the Chat- form.
        // Both stay in the protected inner headers on encrypted mail.
        `Disposition-Notification-To: ${cfg.address}`,
        `Chat-Disposition-Notification-To: ${cfg.address}`,
      ]
      : []
    const idHeader = headerMessageId(messageId)
    const realTo = `<${to}>`
    const autocryptInner = encrypt
      ? [`Autocrypt: ${autocryptHeader(cfg.address, identity.publicB64, cfg.key.preferEncryptMutual)}`]
      : []
    // Delta Chat §5.3: encrypted mail keeps only minimal outer routing headers;
    // the real routing, subject, date, Autocrypt key and metadata are protected
    // inner headers, with HP-Outer recording the exact outer copies.
    const innerHeaders = encrypt
      ? [
        `From: ${formatMailbox(cfg.displayName, cfg.address)}`,
        `To: ${realTo}`,
        `Subject: ${subjectHeader}`,
        `Date: ${date}`,
        `Message-ID: ${idHeader}`,
        ...outerHeaderProtection({
          from: cfg.address,
          to: HIDDEN_RECIPIENTS,
          subjectHeader: OUTER_SUBJECT_PLACEHOLDER,
          date: outerDate,
          messageIdHeader: idHeader,
        }),
        ...(replyId ? [`In-Reply-To: ${replyId}`, `References: ${replyId}`] : []),
        ...autocryptInner,
        'Chat-Version: 1.0',
        ...receiptHeaders,
        ...headers,
      ]
      : []
    const protectedBody = await protect(
      buildInnerMime({
        text,
        attachments,
        headers: innerHeaders,
        protectedHeaders: Boolean(encrypt),
      }),
      to,
      encrypt,
      peerKey,
    )
    const raw = buildMail({
      cfg,
      to,
      subject: encrypt ? OUTER_SUBJECT_PLACEHOLDER : finalSubject,
      toHeader: encrypt ? HIDDEN_RECIPIENTS : undefined,
      inReplyTo,
      messageId,
      date: encrypt ? outerDate : date,
      // Encrypted mail carries From and Autocrypt inside the protected MIME
      // root; the outer From is the bare address required by Delta Chat.
      from: encrypt ? cfg.address : undefined,
      publicB64: encrypt ? undefined : identity.publicB64,
      contentType: protectedBody.contentType,
      body: protectedBody.body,
      headers: encrypt ? [] : [...headers, ...receiptHeaders],
      chatVersion: !encrypt,
      bridgeMarker: !encrypt,
      includeThread: !encrypt,
    })
    const encrypted = protectedBody.contentType.includes('encrypted')
    if (retired || controller.signal.aborted || (leaseAttempted && !leaseHeld)) {
      throw new Error('Bridge is stopping')
    }
    const preview = responsePreview(
      String(text || '') || (attachments.length ? `[${attachments.length} attachment(s)]` : ''),
    )
    debug(
      'outbound',
      'transmit',
      `to=${to}${sessionID ? ` session=${sessionID}` : ''} subject="${responsePreview(finalSubject, 120)}" `
        + `encrypted=${encrypted} attachments=${attachments.length} chars=${String(text || '').length} `
        + `bytes=${raw.length} preview="${preview}"`,
    )
    if (preview && state.data.meta.lastResponsePreview !== preview) {
      state.data.meta.lastResponsePreview = preview
      try {
        await state.save()
      } catch (error) {
        log(`Could not save response preview: ${error.message}`)
      }
    }
    let queued = false
    try {
      await sender.send(raw, to)
    } catch (error) {
      queued = true
      debug('outbound', 'send-error', `to=${to} messageId=${messageId} error=${error?.message || error}`)
      await queueReply({
        raw, to, messageId, sessionID, subject: finalSubject, encrypted, error,
        allowSelf: selfRecipient,
      })
    }
    if (!queued) {
      await rememberSent(messageId, to, sessionID, finalSubject)
      // Self-recipient mail is only used by loopback self-tests. Never let it
      // add a thread or overwrite the pinned contact's session mapping.
      if (sessionID && !selfRecipient) await rememberThread(messageId, sessionID, to)
    }
    debug(
      'outbound',
      queued ? 'queued' : 'sent',
      `to=${to}${sessionID ? ` session=${sessionID}` : ''} messageId=${messageId} encrypted=${encrypted} `
        + `subject="${responsePreview(finalSubject, 120)}" bytes=${raw.length}`,
    )
    const delivery = queued ? 'Queued' : 'Sent'
    log(`${delivery} ${encrypted ? 'encrypted' : 'cleartext'} reply to ${to}${sessionID ? ` [session:${sessionID}]` : ''}`)
    return { delivery, queued, messageId, encrypted, subject: finalSubject, bytes: raw.length, preview }
  }

  /** Send an RFC 8098 MDN in the Delta Chat §16.2 protected shape. */
  async function sendReadReceipt(to, originalMessageID) {
    if (cfg.remote?.readReceipts === false) return
    const domain = cfg.address.split('@')[1] || 'localhost'
    const messageId = `${Date.now()}.${randomUUID()}@${domain}`
    const idHeader = headerMessageId(messageId)
    const date = new Date().toUTCString()
    const outerDate = randomizedOuterDate()
    const subject = 'Receipt Notification'
    const subjectHeader = encodeHeader(safeHeaderValue(subject, 1000))
    const id = normalizeMessageId(originalMessageID).replace(/[\r\n]/g, '')
    // §16.2: an MDN is always asymmetric. If the contact has no usable key,
    // encrypt and send the receipt to self only rather than leaking it.
    let recipient = to
    let peerKey = await firstUsableEncryptionKey(state.data.peers[to]?.keydata, cfg.pinned.keyB64)
    if (!peerKey) {
      recipient = cfg.address
      peerKey = identity.publicB64
    }
    const realTo = `<${recipient}>`
    const receipt = buildReadReceiptMime({
      originalMessageID,
      protectedHeaders: true,
      headers: [
        `From: ${formatMailbox(cfg.displayName, cfg.address)}`,
        `To: ${realTo}`,
        `Subject: ${subjectHeader}`,
        `Date: ${date}`,
        `Message-ID: ${idHeader}`,
        ...outerHeaderProtection({
          from: cfg.address,
          to: HIDDEN_RECIPIENTS,
          subjectHeader: OUTER_SUBJECT_PLACEHOLDER,
          date: outerDate,
          messageIdHeader: idHeader,
        }),
        `Autocrypt: ${autocryptHeader(cfg.address, identity.publicB64, cfg.key.preferEncryptMutual)}`,
        'Chat-Version: 1.0',
        'Auto-Submitted: auto-replied',
        `X-OpenCode-Read-Receipt: ${id}`,
      ],
    })
    const protectedBody = await protect(receipt, recipient, true, peerKey)
    // RFC 8098: an MDN must not request another MDN and must use a null
    // envelope sender so no delivery status notification bounces back.
    const raw = buildMail({
      cfg,
      to: recipient,
      subject: OUTER_SUBJECT_PLACEHOLDER,
      toHeader: HIDDEN_RECIPIENTS,
      date: outerDate,
      messageId,
      from: cfg.address,
      contentType: protectedBody.contentType,
      body: protectedBody.body,
      headers: [],
      chatVersion: false,
      bridgeMarker: false,
      includeThread: false,
    })
    debug('receipt', 'send', `to=${recipient} originalMessageID=${id} selfOnly=${recipient !== to} bytes=${raw.length}`)
    await sender.send(raw, recipient, { envelopeFrom: '' })
    debug('receipt', 'sent', `to=${recipient} originalMessageID=${id}`)
    log(`Sent read receipt to ${recipient}${recipient !== to ? ' (self only)' : ''} for ${id}`)
  }

  async function handleReadReceipt(from, receipt) {
    const action = String(receipt?.action || '').trim().toLowerCase()
    const id = normalizeMessageId(receipt?.originalMessageID)
    debug('receipt', 'received', `from=${from} action=${action || '(blank)'} originalMessageID=${id || '(none)'}`)
    // Only an unambiguous displayed notification confirms reading. Blank,
    // failed, denied, delayed, deleted and modifier-laden MDNs are delivery
    // information, not read receipts.
    if (action !== 'displayed') {
      log(`Ignoring ${action} disposition notification from ${from}`)
      return
    }
    if (!id) return
    const entry = state.data.sent[id]
    if (!entry || entry.to !== from || entry.receiptAt) return
    entry.receiptAt = Date.now()
    await state.save()
    debug('receipt', 'confirmed', `from=${from} originalMessageID=${id}`)
    log(`Read receipt confirmed from ${from} for ${id}`)
  }

  /** Send the one-time encrypted welcome mail with the full command list. */
  async function maybeSendWelcome(from, message, sessionID = '') {
    const flag = `welcome:${from}:${cfg.pinned.fingerprint}`
    if (state.data.meta[flag]) return
    const status = await getStatus()
    // Autocrypt confirms that the learned key matches the pin; SecureJoin also
    // has a verified handshake. Both establish trusted encrypted contact and
    // both get exactly one welcome mail.
    if (!status.established) return
    await transmit({
      to: from,
      sessionID,
      subject: `Re: ${message.subject || 'Connected'}`,
      inReplyTo: message.messageId,
      headers: ['X-OpenCode-Handshake: autocrypt-confirm', 'X-OpenCode-Command: help'],
      encrypt: true,
      text: [
        `Key confirmed for ${from}.`,
        `Fingerprint: ${cfg.pinned.fingerprint}`,
        'OpenCode will now sign and encrypt replies to this address.',
        '',
        formatRemoteHelp(cfg.remote, {
          sessionID,
          sessionTitle: status.sessionTitle,
        }),
      ].join('\n'),
    })
    state.data.meta[flag] = Date.now()
    await state.save()
  }

  async function sendFile({ sessionID, filePath, text }) {
    assertLeaseOwner()
    if (emailDisabled()) return { content: 'Email bridge is disabled; no project files are being sent.' }
    if (cfg.remote.sendFiles === false) {
      return { content: 'Sending project files by email is disabled in the GUI.' }
    }
    const to = contactForSession(sessionID)
    if (!to || !allowed(String(to).toLowerCase())) {
      return { content: 'This session is not linked to an Autocrypt contact' }
    }
    const root = await sessionRoot(sessionID)
    const target = await safeProjectPath(root, path.resolve(root, String(filePath)))
    if (!target) {
      return { content: 'Refusing to send a file outside the project directory' }
    }
    const content = await readFileWithinLimit(target, cfg.maxAttachmentBytes)
    if (!content) {
      return { content: `Refusing to send a file larger than ${cfg.maxAttachmentBytes} bytes or one that is not a regular file` }
    }
    const filename = safeFilename(path.basename(target))
    await transmit({
      to,
      sessionID,
      text: String(text || ''),
      attachments: [{ filename, contentType: contentTypeOf(filename), content }],
    })
    return { content: `Sent ${filename} to ${to}` }
  }

  /**
   * Attach files the session produced (mockups, screenshots, PDFs, text) to the
   * final reply. Only files inside the session project are eligible: remote or
   * out-of-sandbox paths stay high-risk and are never attached automatically.
   */
  async function attachmentsFromSession(messages, sessionID) {
    if (cfg.remote.sendFiles === false) return []
    const root = await sessionRoot(sessionID)
    const collected = []
    const seen = new Set()
    for (const entry of messages) {
      if (entry.type !== 'assistant' || entry.error) continue
      for (const part of entry.content || []) {
        if (part?.type !== 'file') continue
        let candidate = ''
        if (part.source?.type === 'file' && part.source.path) {
          candidate = String(part.source.path)
        } else if (part.url) {
          candidate = String(part.url).startsWith('file://') ? fileURLToPath(part.url) : String(part.url)
        }
        if (!candidate || !path.isAbsolute(candidate)) continue
        const target = await safeProjectPath(root, candidate)
        if (!target) continue
        const filename = safeFilename(part.filename || path.basename(target))
        const contentType = contentTypeOf(filename, part.mime)
        if (!ALLOWED_ATTACHMENT_TYPES.has(contentType)) continue
        let content
        try {
          content = await readFileWithinLimit(target, cfg.maxAttachmentBytes)
        } catch (error) {
          log(`Skipping session file ${filename}: ${error.message}`)
          continue
        }
        if (!content || !content.byteLength || content.byteLength > cfg.maxAttachmentBytes) continue
        const key = `${filename}:${content.byteLength}`
        if (seen.has(key)) continue
        seen.add(key)
        collected.push({ filename, contentType, content })
        if (collected.length >= 8) return collected
      }
    }
    return collected
  }

  /** SecureJoin v3: this bridge joins the invite supplied by the pinned contact. */
  function emailFromHeader(value) {
    const text = String(value || '')
    return /<([^<>\s@]+@[^<>\s>]+)>/.exec(text)?.[1]?.toLowerCase()
      || /([^<>\s@]+@[^<>\s>]+)/.exec(text)?.[1]?.toLowerCase()
      || ''
  }

  function secureJoinAuth() {
    const auth = String(cfg.pinned.secureJoin?.auth || '').trim()
    if (!auth) {
      throw new Error('SecureJoin requires an auth code (`s=`) from the contact invite URL or the SecureJoin auth field')
    }
    if (!/^[A-Za-z0-9_-]{11,32}$/.test(auth)) {
      throw new Error('SecureJoin auth must be 11-32 URL-safe characters')
    }
    return auth
  }

  function secureJoinSecret(auth) {
    return `securejoin/${cfg.pinned.fingerprint}/${auth}`
  }

  function pendingSecureJoin() {
    if (cfg.remote.mode !== 'securejoin') return undefined
    if (!cfg.pinned.contact || !cfg.pinned.fingerprint) return undefined
    const auth = String(cfg.pinned.secureJoin?.auth || '').trim()
    if (!auth) return undefined
    return {
      auth,
      address: cfg.pinned.contact,
      fingerprint: cfg.pinned.fingerprint,
      name: String(cfg.pinned.secureJoin?.name || ''),
      version: String(cfg.pinned.secureJoin?.version || '3'),
    }
  }

  async function startSecureJoin() {
    assertLeaseOwner()
    if (cfg.remote.mode !== 'securejoin') {
      throw new Error('SecureJoin is only available in SecureJoin remote mode')
    }
    const invite = pendingSecureJoin()
    if (!invite) throw new Error('SecureJoin requires pinnedContact, pinnedFingerprint and an auth code')
    const auth = secureJoinAuth()
    if (invite.version && invite.version !== '3') {
      throw new Error('Only contact SecureJoin v3 is supported; set the invite version to 3')
    }
    delete state.data.peers[cfg.pinned.contact]
    state.data.handshake.secureJoin = {
      auth,
      address: invite.address,
      fingerprint: invite.fingerprint,
      name: invite.name,
      version: invite.version,
      createdAt: Date.now(),
      status: 'request-sent',
      verified: false,
    }
    await setHandshake({
      phase: 'awaiting-pubkey', established: false, verified: false, lastError: '',
    })
    try {
      await sendSecureJoinRequestPubkey(invite.address, auth)
    } catch (error) {
      state.data.handshake.secureJoin.status = 'error'
      await state.save()
      throw error
    }
    onStatus(await getStatus())
    return getStatus()
  }

  /** Abort a pending SecureJoin. Late contact replies are ignored until restarted. */
  async function cancelSecureJoin() {
    assertLeaseOwner()
    if (cfg.remote.mode !== 'securejoin') {
      throw new Error('Cancel SecureJoin is only available in SecureJoin remote mode')
    }
    const previous = state.data.handshake.secureJoin || {}
    delete state.data.peers[cfg.pinned.contact]
    state.data.handshake = {
      phase: 'idle',
      established: false,
      verified: false,
      lastError: '',
      secureJoin: {
        ...previous,
        status: 'cancelled',
        verified: false,
        cancelledAt: Date.now(),
      },
    }
    state.data.outbox = []
    await state.save()
    log(`SecureJoin cancelled for ${cfg.pinned.contact || 'unknown contact'}`)
    onStatus(await getStatus())
    return getStatus()
  }

  async function sendSecureJoinRequestPubkey(to, auth) {
    // Bob's v3 request is symmetric and deliberately unsigned: Alice proves
    // herself by returning a signed pubkey encrypted with the same secret.
    const messageId = `${Date.now()}.${randomUUID()}@${cfg.address.split('@')[1] || 'localhost'}`
    const idHeader = headerMessageId(messageId)
    const date = new Date().toUTCString()
    const outerDate = randomizedOuterDate()
    const subjectHeader = encodeHeader(safeHeaderValue('Secure-Join', 1000))
    // §18.4 symmetric SecureJoin inner shape: no From, no Autocrypt, hidden
    // recipients, real Date, Secure-Join step/auth and bot Auto-Submitted.
    const inner = buildInnerMime({
      text: 'Secure-Join',
      protectedHeaders: true,
      headers: [
        `To: ${HIDDEN_RECIPIENTS}`,
        `Date: ${date}`,
        `Message-ID: ${idHeader}`,
        `Subject: ${subjectHeader}`,
        'Secure-Join: vc-request-pubkey',
        `Secure-Join-Auth: ${auth}`,
        'Auto-Submitted: auto-generated',
        'Chat-Version: 1.0',
      ],
    })
    const armored = await encryptMimeWithPassword(inner.entity, secureJoinSecret(auth), undefined)
    const pgp = buildPgpMime(armored)
    const raw = buildMail({
      cfg,
      to,
      subject: OUTER_SUBJECT_PLACEHOLDER,
      toHeader: HIDDEN_RECIPIENTS,
      messageId,
      date: outerDate,
      contentType: pgp.contentType,
      body: pgp.body,
      from: cfg.address,
      headers: [],
      chatVersion: false,
      bridgeMarker: false,
      includeThread: false,
    })
    await sender.send(raw, to)
    log(`Sent SecureJoin vc-request-pubkey to ${to}`)
  }

  async function sendSecureJoinRequestWithAuth(to, auth, peerKeyB64) {
    const messageId = `${Date.now()}.${randomUUID()}@${cfg.address.split('@')[1] || 'localhost'}`
    const idHeader = headerMessageId(messageId)
    const date = new Date().toUTCString()
    const outerDate = randomizedOuterDate()
    const subjectHeader = encodeHeader(safeHeaderValue('Secure-Join', 1000))
    const realTo = `<${to}>`
    const inner = buildInnerMime({
      text: 'Secure-Join',
      protectedHeaders: true,
      headers: [
        `From: ${formatMailbox(cfg.displayName, cfg.address)}`,
        `To: ${realTo}`,
        `Subject: ${subjectHeader}`,
        `Date: ${date}`,
        `Message-ID: ${idHeader}`,
        ...outerHeaderProtection({
          from: cfg.address,
          to: HIDDEN_RECIPIENTS,
          subjectHeader: OUTER_SUBJECT_PLACEHOLDER,
          date: outerDate,
          messageIdHeader: idHeader,
        }),
        'Auto-Submitted: auto-generated',
        'Secure-Join: vc-request-with-auth',
        `Secure-Join-Auth: ${auth}`,
        `Secure-Join-Fingerprint: ${selfFingerprint}`,
        `Autocrypt: ${autocryptHeader(cfg.address, identity.publicB64, true)}`,
        // Delta Chat requires a signed Autocrypt-Gossip header carrying its
        // own public key before it accepts vc-request-with-auth. Without this,
        // Alice ignores the message as "No self addr+pubkey gossip found".
        `Autocrypt-Gossip: ${autocryptGossipHeader(to, peerKeyB64)}`,
        'Chat-Version: 1.0',
      ],
    })
    const armored = await encryptMime(inner.entity, identity, [peerKeyB64])
    const pgp = buildPgpMime(armored)
    const raw = buildMail({
      cfg,
      to,
      subject: OUTER_SUBJECT_PLACEHOLDER,
      toHeader: HIDDEN_RECIPIENTS,
      messageId,
      date: outerDate,
      from: cfg.address,
      contentType: pgp.contentType,
      body: pgp.body,
      headers: [],
      chatVersion: false,
      bridgeMarker: false,
      includeThread: false,
    })
    await sender.send(raw, to)
    log(`Sent SecureJoin vc-request-with-auth to ${to}`)
  }

  /** Bob side of SecureJoin v3. Returns true when the raw message was consumed. */
  async function handleSecureJoinPubkey(raw) {
    if (state.data.handshake.secureJoin?.cancelledAt) return false
    const invite = pendingSecureJoin()
    if (!invite) return false
    const status = String(state.data.handshake.secureJoin?.status || '')
    if (status === 'auth-sent' || status === 'verified') return false
    const outer = parseRawHeaders(raw)
    const from = emailFromHeader(outer.get('from'))
    if (from && from !== cfg.pinned.contact) return false
    const armored = extractArmored(raw)
    if (!armored) return false
    let opened
    try {
      opened = await decryptMessageWithPasswordDetailed(armored, secureJoinSecret(invite.auth))
    } catch {
      return false
    }
    const inner = parseRawHeaders(opened.data)
    const step = secureJoinFrom(outer, inner, false)
    if (step?.step !== 'vc-pubkey' || step.auth !== invite.auth) return false

    const autocrypt = parseAutocryptHeaders(headerValues(opened.data, 'autocrypt'), cfg.pinned.contact)
    const bootstrap = cfg.pinned.keyB64 || state.data.peers[cfg.pinned.contact]?.keydata || ''
    const peerKey = autocrypt?.keydata || bootstrap
    if (!peerKey) return false
    let peerFingerprint = ''
    try {
      peerFingerprint = await keyFingerprint(peerKey)
    } catch {
      return false
    }
    if (peerFingerprint !== cfg.pinned.fingerprint) {
      log(`Ignoring SecureJoin pubkey with fingerprint ${peerFingerprint}`)
      return false
    }
    try {
      const checked = await decryptMessageWithPasswordDetailed(armored, secureJoinSecret(invite.auth), peerKey)
      if (!checked.signatureVerified) return false
    } catch (error) {
      log(`Ignoring unsigned SecureJoin pubkey: ${error.message}`)
      return false
    }

    state.data.peers[cfg.pinned.contact] = {
      keydata: peerKey,
      fingerprint: peerFingerprint,
      preferEncrypt: Boolean(autocrypt?.preferEncrypt),
      name: String(state.data.peers[cfg.pinned.contact]?.name || ''),
      seenAt: Date.now(),
      autocrypt: true,
    }
    state.data.handshake.secureJoin.status = 'pubkey-received'
    await state.save()
    await sendSecureJoinRequestWithAuth(cfg.pinned.contact, invite.auth, peerKey)
    state.data.handshake.secureJoin.status = 'auth-sent'
    await state.save()
    onStatus(await getStatus())
    return true
  }

  async function handleSecureJoinContactConfirm(from, message) {
    if (state.data.handshake.secureJoin?.cancelledAt) return false
    const invite = pendingSecureJoin()
    if (!invite || message.secureJoin?.step !== 'vc-contact-confirm') return false
    const confirmSeenId = `securejoin-confirm:${message.messageId}`
    if (String(state.data.handshake.secureJoin?.status || '') !== 'auth-sent') {
      log('Ignoring SecureJoin confirmation outside the auth-sent state')
      return false
    }
    if (!message.encrypted || !message.signatureVerified) {
      log('Ignoring unsigned or unencrypted SecureJoin confirmation')
      return false
    }
    if (seenBefore(confirmSeenId)) {
      log('Ignoring replayed SecureJoin confirmation')
      return true
    }
    const peerKey = message.autocrypt?.keydata || state.data.peers[from]?.keydata || ''
    if (!peerKey) return false
    let peerFingerprint = ''
    try {
      peerFingerprint = await keyFingerprint(peerKey)
    } catch {
      return false
    }
    if (peerFingerprint !== cfg.pinned.fingerprint) {
      log(`Ignoring SecureJoin confirmation with fingerprint ${peerFingerprint}`)
      return false
    }
    await markSeen(confirmSeenId)
    state.data.peers[from] = {
      keydata: peerKey,
      fingerprint: peerFingerprint,
      preferEncrypt: Boolean(message.autocrypt?.preferEncrypt),
      name: String(state.data.peers[from]?.name || message.fromName || ''),
      seenAt: Date.now(),
      autocrypt: true,
    }
    state.data.handshake.secureJoin.status = 'verified'
    state.data.handshake.secureJoin.verified = true
    // Any reply queued before verification may be cleartext or addressed under
    // the old trust state. It must not be delivered now.
    state.data.outbox = []
    await state.save()
    await setHandshake({ phase: 'verified', established: true, verified: true, lastError: '' })
    log(`SecureJoin verified ${from} with fingerprint ${cfg.pinned.fingerprint}`)
    try {
      const sessionID = await sessionFor(from)
      await maybeSendWelcome(from, message, sessionID)
    } catch (error) {
      log(`Could not send welcome mail: ${error.message}`)
    }
    return true
  }

  async function startAutocryptHandshake(force = false) {
    assertLeaseOwner()
    if (!cfg.pinned.contact) throw new Error('Autocrypt handshake requires pinnedContact')
    if (!force && state.data.peers[cfg.pinned.contact]?.keydata) {
      await setHandshake({ phase: 'ready', established: true, lastError: '' })
      return getStatus()
    }
    await setHandshake({ phase: 'awaiting-reply', established: false, verified: false, lastError: '' })
    await transmit({
      to: cfg.pinned.contact,
      subject: `Connect ${cfg.displayName}`,
      text: [
        `Hello from ${cfg.displayName}.`,
        'Please reply to this message once so OpenCode can learn your public key.',
        'The key is accepted only if its fingerprint matches the pinned value.',
      ].join('\n\n'),
      headers: ['X-OpenCode-Handshake: autocrypt-request'],
      encrypt: false,
    })
    return getStatus()
  }

  async function sendCommandReply(from, message, sessionID, text, kind = 'session-command') {
    await transmit({
      to: from,
      sessionID,
      subject: `Re: ${message.subject || 'OpenCode session'}`,
      inReplyTo: message.messageId,
      headers: [`X-OpenCode-Command: ${kind}`],
      text,
    })
  }

  /** Choose the OpenCode session for one inbound email. */
  async function resolveInboundSession(from, message, command) {
    const wasDisabled = emailDisabled()
    if (command?.command === 'use') {
      if (/^(none|off|disable|disabled)$/i.test(String(command.argument || '').trim())) {
        state.data.sessions[from] = ''
        delete state.data.watches[from]
        await state.save()
        return { sessionID: '', reason: 'disabled', note: 'Email bridge disabled (no session bound)' }
      }
      const catalog = await listSessions()
      const match = resolveSessionRef(catalog.sessions, command.argument, orderedSessions(catalog))
      if (!match) throw new Error(`Unknown session "${command.argument}"; use !sessions to list sessions`)
      if (wasDisabled) {
        // An explicit !use from the disabled state re-enables the bridge and
        // becomes the new default session, so later replies stay enabled.
        state.data.sessions[from] = match.id
        state.data.sessionContacts[match.id] = from
      }
      const watchChanged = await refreshWatchBinding(from, match.id)
      if (wasDisabled || watchChanged) await state.save()
      await rememberThread(message.messageId, match.id, from)
      return { sessionID: match.id, reason: 'use', note: `Using session ${match.id} (${match.title})` }
    }
    if (command?.command === 'new') {
      const fallback = await sessionFor(from)
      let current = null
      try {
        current = await ctx.session.get({ sessionID: fallback })
      } catch {}
      const created = await createAndBindSession(command.argument, current?.location?.directory, wasDisabled)
      await rememberThread(message.messageId, created.sessionID, from)
      return {
        sessionID: created.sessionID,
        reason: 'new',
        note: `Created session ${created.sessionID} (${created.title}) in ${created.directory}`,
      }
    }
    if (command?.command === 'default') {
      const target = await sessionFor(from)
      if (target) await rememberThread(message.messageId, target, from)
      return {
        sessionID: target,
        reason: 'default',
        note: target ? `Returned to default session ${target}` : 'Email bridge is disabled; use !use <session> to re-enable it',
      }
    }

    // An explicit empty binding disables email control. Local commands and
    // explicit !use / !new above still work so the contact can re-enable it.
    if (state.data.sessions[from] === '') {
      return { sessionID: '', reason: 'disabled', note: 'Email bridge is disabled; use !use <session> to re-enable it' }
    }

    // Delta Chat keeps the subject on replies, so the marker is the strongest
    // signal. Threading headers are the fallback for other mail clients.
    const subjectSessionID = sessionFromSubject(message.subject)
    if (subjectSessionID && await sessionExists(subjectSessionID)) {
      state.data.sessionContacts[subjectSessionID] = from
      await state.save()
      return { sessionID: subjectSessionID, reason: 'subject' }
    }
    const threaded = await threadSession(message)
    if (threaded) return { sessionID: threaded, reason: 'thread' }
    return { sessionID: await sessionFor(from), reason: 'default' }
  }

  async function answerDecision(from, message, command) {
    if (emailDisabled()) {
      await sendCommandReply(from, message, '', 'Email bridge is disabled; no permission decisions are accepted.', 'disabled')
      return
    }
    if (!cfg.remote.decisions) {
      await sendCommandReply(from, message, '', 'Permission decisions by email are disabled in Settings → Autocrypt Bridge → Remote controls.', 'error')
      return
    }
    const pending = findPending(state.data.pending, from, command.argument)
    if (!pending) {
      await sendCommandReply(from, message, '', `Unknown decision code "${command.argument || ''}". Use the code in the decision email.`, 'error')
      return
    }
    if (pending.answered) return
    if (pending.risk.level === 'high' && !cfg.remote.highRiskDecisions) {
      await sendCommandReply(from, message, pending.sessionID, [
        `Decision ${pending.code} is HIGH RISK: ${pending.risk.reasons.join('; ') || pending.action}.`,
        'Email approval is disabled for high-risk requests.',
        'Enable it in Settings → Autocrypt Bridge → Remote controls, or answer at the desktop.',
      ].join('\n'), 'error')
      return
    }
    const wantsAlways = /\balways\b/i.test(command.rest)
    const decision = command.command === 'deny'
      ? 'reject'
      : (wantsAlways && pending.options.includes('always') ? 'always' : 'once')
    const note = decision === 'reject' ? cleanRemoteNote(command.rest) : ''
    try {
      assertNotStopping()
      await ctx.permission.reply({
        sessionID: pending.sessionID,
        requestID: pending.requestID,
        decision,
        ...(note ? { message: note } : {}),
      })
    } catch (error) {
      await sendCommandReply(from, message, pending.sessionID, `Could not record the decision: ${error.message}`, 'error')
      return
    }
    pending.answered = true
    pending.repliedAt = Date.now()
    await state.save()
    await sendCommandReply(from, message, pending.sessionID, `Decision recorded: ${decision} for ${pending.code}. The desktop session can continue.`)
  }

  async function answerQuestion(from, message, command) {
    if (emailDisabled()) {
      await sendCommandReply(from, message, '', 'Email bridge is disabled; no question answers are accepted.', 'disabled')
      return
    }
    if (!cfg.remote.questions) {
      await sendCommandReply(from, message, '', 'Multiple-choice answers by email are disabled in Settings → Autocrypt Bridge → Remote controls.', 'error')
      return
    }
    const pending = findPending(state.data.questions, from, command.argument)
    if (!pending) {
      await sendCommandReply(from, message, '', `Unknown question code "${command.argument || ''}". Use the code in the question email.`, 'error')
      return
    }
    const parsed = parseQuestionAnswers(pending.fields, command.rest)
    if (parsed.error) {
      await sendCommandReply(from, message, pending.sessionID, `${parsed.error}\n\nUse: !answer ${pending.code} 1`, 'error')
      return
    }
    if (pending.answered || pending.repliedAt || pending.submittedAt) return
    const entries = Object.entries(parsed.answer).map(([key, value]) => ({ key, value }))
    const submittedAt = Date.now()
    pending.submittedAt = submittedAt
    pending.lastAnswer = entries
    pending.completionNotified = false
    await state.save()
    // OpenCode's server plugin API can complete native forms directly. The GUI
    // event remains as a fallback for older hosts, but its delivery is not
    // acknowledged, so it must not fail silently or suppress retries forever.
    const directReply = typeof ctx.session?.form?.reply === 'function'
    try {
      assertNotStopping()
      if (directReply) {
        await ctx.session.form.reply({
          sessionID: pending.sessionID,
          formID: pending.formID,
          answer: parsed.answer,
        })
      } else {
        await onQuestionAnswer({
          formID: pending.formID,
          sessionID: pending.sessionID,
          answer: entries,
        })
        if (pending.submittedAt === submittedAt && !pending.completionNotified && !pending.answered && !pending.repliedAt) {
          scheduleQuestionReplyTimeout(pending, submittedAt)
        }
      }
    } catch (error) {
      clearQuestionReplyTimer(pending.formID)
      pending.submittedAt = 0
      pending.lastAnswer = []
      pending.completionNotified = false
      state.data.meta.lastQuestionWarning = `Question ${pending.code}: ${error.message}`
      await state.save()
      await sendCommandReply(from, message, pending.sessionID, `Could not forward the answer: ${error.message}`, 'error')
      return
    }
    if (directReply) {
      await confirmQuestionReply({ formID: pending.formID, ok: true })
    }
  }

  async function confirmQuestionReply({ formID, ok, error = '' }) {
    assertLeaseOwner()
    const id = String(formID || '')
    clearQuestionReplyTimer(id)
    const pending = state.data.questions[id]
    if (!pending || pending.completionNotified) return
    if (!ok && (pending.answered || pending.repliedAt)) return
    pending.completionNotified = true
    if (ok) {
      pending.answered = true
      pending.repliedAt = Date.now()
      if (String(state.data.meta.lastQuestionWarning || '').startsWith(`Question ${pending.code}:`)) {
        delete state.data.meta.lastQuestionWarning
      }
      await state.save()
      await transmit({
        to: pending.from,
        sessionID: pending.sessionID,
        subject: `Re: Question: ${pending.title}`,
        headers: ['X-OpenCode-Command: question-answered'],
        text: `Question ${pending.code} was completed. The session can continue.`,
      })
      return
    }
    pending.submittedAt = 0
    pending.repliedAt = 0
    pending.lastAnswer = []
    state.data.meta.lastQuestionWarning = `Question ${pending.code}: ${error || 'the desktop could not complete the form'}`
    await state.save()
    await transmit({
      to: pending.from,
      sessionID: pending.sessionID,
      subject: `Re: Question: ${pending.title}`,
      headers: ['X-OpenCode-Command: error'],
      text: [
        `The desktop could not complete question ${pending.code}: ${error || 'unknown error'}`,
        '',
        `Retry with the same choices: !answer ${pending.code} <choice>`,
      ].join('\n'),
    })
  }

  async function localCommandReply(from, message, command, catalog, sessionID, resolution) {
    switch (command.command) {
      case 'sessions':
        return `${formatSessionDirectory(catalog, catalog.boundSessionID, catalog.emailDisabled)}\n\nUse !help for the full remote-control list.`
      case 'help': {
        const status = await getStatus()
        return formatRemoteHelp(cfg.remote, {
          sessionID,
          sessionTitle: status.sessionTitle,
        })
      }
      case 'status': {
        const status = await getStatus()
        return [
          `Email-bound session: ${status.sessionID || '(none)'}`,
          `Title: ${status.sessionTitle || '(untitled)'}`,
          `Directory: ${status.sessionDirectory || '(unknown)'}`,
          `Project: ${status.sessionProjectID || '(none)'}`,
          `This thread's session: ${sessionID}`,
          `Established: ${status.established ? 'yes' : 'no'}`,
          `Verified: ${status.verified ? 'yes' : 'no'}`,
          `Permission decisions: ${cfg.remote.decisions ? 'on' : 'off'}`,
          `Multiple-choice answers: ${cfg.remote.questions ? 'on' : 'off'}`,
          `High-risk email approval: ${cfg.remote.highRiskDecisions ? 'on' : 'off'}`,
          `Session watch: ${cfg.remote.watch ? 'on' : 'off'}`,
          `Read receipts: ${cfg.remote.readReceipts === false ? 'off' : 'on'}`,
          `Progressive replies: ${cfg.remote.progress === false ? 'off' : `on (${cfg.remote.progressIntervalMs || 20000} ms)`}`,
        ].join('\n')
      }
      case 'peek': {
        if (!cfg.remote.peek) return 'Session output by email is disabled in the GUI.'
        if (!sessionID) return 'No session is bound. Use !peek <session> or !use <session> first.'
        let target = sessionID
        let limit = 5
        for (const token of [command.argument, command.rest].filter(Boolean)) {
          if (/^\d+$/.test(token)) limit = Number(token)
          else {
            const match = resolveSessionRef(catalog.sessions, token, orderedSessions(catalog))
            if (!match) throw new Error(`Unknown session "${token}"; use !sessions to list sessions`)
            target = match.id
          }
        }
        return formatPeek(await ctx.session.context({ sessionID: target }), limit)
      }
      case 'tail': {
        if (!cfg.remote.tail) return 'Terminal tail by email is disabled in the GUI.'
        if (!sessionID) return 'No session is bound. Use !use <session> first.'
        if (!ctx.experimental?.terminal?.read) return 'This OpenCode version does not expose a terminal tail to plugins.'
        const tokens = [command.argument, command.rest].filter(Boolean)
        const lineToken = tokens.find((token) => /^\d+$/.test(token))
        const lines = Math.max(1, Math.min(Number(lineToken) || 80, 500))
        const result = await ctx.experimental.terminal.read({ sessionID, lines })
        const text = typeof result === 'string'
          ? result
          : String(result?.text || result?.output || JSON.stringify(result || ''))
        return text.trim().slice(-12_000) || `No terminal output for session ${sessionID}.`
      }
      case 'send': {
        if (!cfg.remote.sendFiles) return 'Sending project files by email is disabled in the GUI.'
        if (!sessionID) return 'No session is bound. Use !use <session> first.'
        const filePath = [command.argument, command.rest].filter(Boolean).join(' ').trim()
        if (!filePath) return 'Usage: !send <project-file>'
        const result = await sendFile({ sessionID, filePath, text: 'Attached on request.' })
        return result.content
      }
      case 'watch': {
        if (!cfg.remote.watch) return 'Session watch is disabled in the GUI.'
        let target = sessionID
        let targetLabel = ''
        if (command.argument) {
          const match = resolveSessionRef(catalog.sessions, command.argument, orderedSessions(catalog))
          if (!match) throw new Error(`Unknown session "${command.argument}"; use !sessions to list sessions`)
          target = match.id
          if (match.alias) targetLabel = ` (#${match.alias})`
        }
        if (!target) return 'No session is bound. Use !watch <session> or !use <session> first.'
        state.data.watches[from] = {
          sessionID: target,
          inReplyTo: message.messageId,
          subject: message.subject,
          at: Date.now(),
        }
        await state.save()
        await baselineWatch(target)
        // The confirmation carries the watched session marker so replies in
        // this thread continue in the watched session instead of whichever
        // thread the !watch command was sent from.
        return {
          sessionID: target,
          text: `Watching session ${target}${targetLabel}. You will get an encrypted mail when it finishes, fails or asks for a decision. Replies in this thread now go to that session; use !use <session> or !default to switch. Use !unwatch to stop.`,
        }
      }
      case 'unwatch': {
        delete state.data.watches[from]
        await state.save()
        return 'Session watch is off for this contact.'
      }
      default:
        return `${resolution.note || `Using session ${sessionID}`}.\n\nFurther replies in this subject stay in this session.`
    }
  }

  const LOCAL_ONLY_COMMANDS = new Set([
    'sessions', 'help', 'status', 'new', 'default',
    'peek', 'tail', 'send', 'watch', 'unwatch',
  ])
  const DECISION_COMMANDS = new Set(['approve', 'deny'])

  /** Bounded retries keep one failing message from blocking the mailbox forever. */
  async function recordInboundFailure(message, error) {
    const id = String(message?.messageId || '')
    if (!id) return false
    const now = Date.now()
    const previous = state.data.retries[id] || { attempts: 0, createdAt: now }
    const attempts = Number(previous.attempts || 0) + 1
    const record = {
      attempts,
      createdAt: Number(previous.createdAt || now),
      lastError: String(error?.message || error || 'inbound failure').slice(0, 500),
      nextAt: now + Math.min(INBOUND_RETRY_MAX_MS, INBOUND_RETRY_BASE_MS * 2 ** Math.min(attempts - 1, 5)),
    }
    if (attempts >= INBOUND_MAX_ATTEMPTS) {
      state.data.quarantine[id] = { ...record, quarantinedAt: now }
      delete state.data.retries[id]
      pruneRecords(state.data.quarantine)
      state.data.meta.lastInboundWarning = `Quarantined message ${id}: ${record.lastError}`
      await state.save()
      debug('inbound', 'quarantined', `messageId=${id} attempts=${attempts} error=${record.lastError}`)
      log(`Quarantined inbound message ${id} after ${attempts} failures: ${record.lastError}`)
      onStatus(await getStatus())
      return 'skip'
    }
    state.data.retries[id] = record
    pruneRecords(state.data.retries)
    await state.save()
    debug('inbound', 'retry', `messageId=${id} attempt=${attempts}/${INBOUND_MAX_ATTEMPTS} error=${record.lastError}`)
    log(`Inbound message ${id} will be retried (${attempts}/${INBOUND_MAX_ATTEMPTS}): ${record.lastError}`)
    return false
  }

  /**
   * Local-only loopback self-test. A one-time random probe is mailed from and to
   * the bridge's own account, signed+encrypted with the bridge key. Only that
   * exact probe is accepted; ordinary mail from the bridge address still goes
   * through the normal pinned-contact gate and is rejected.
   */
  async function runSelfTest(input = {}) {
    assertLeaseOwner()
    assertNotStopping()
    if (!started) throw new Error('Start the Autocrypt bridge before running a self-test')
    if (!debugEnabled) throw new Error('Enable Debug mode and Save & restart before running a self-test')
    const mode = String(input.mode || 'echo').toLowerCase()
    if (!['echo', 'session'].includes(mode)) throw new Error('Self-test mode must be echo or session')
    const now = Date.now()
    if (
      activeSelfTest
      && !['complete', 'failed'].includes(activeSelfTest.state)
      && now - activeSelfTest.updatedAt < SELF_TEST_TTL_MS
    ) {
      throw new Error('A self-test is already in progress; wait for it to finish or try again later')
    }
    let targetSession = ''
    if (mode === 'session') {
      const catalog = await listSessions()
      let requested = String(input.sessionID || '').trim()
      if (!requested) requested = String(state.data.sessions[cfg.pinned.contact] || '')
      if (!requested) throw new Error('No session is bound for the session self-test')
      const match = catalog.sessions.find((entry) => entry.id === requested)
        || resolveSessionRef(catalog.sessions, requested, orderedSessions(catalog))
      if (!match) throw new Error(`Unknown self-test session "${requested}"`)
      targetSession = match.id
    }
    const text = String(input.text || '').trim().slice(0, 2_000)
      || (mode === 'echo'
        ? 'Autocrypt bridge debug loopback ping.'
        : 'Reply briefly to confirm the Autocrypt bridge debug self-test reached this session.')
    const id = randomUUID()
    const probe = {
      id,
      mode,
      state: 'sending',
      sessionID: targetSession,
      startedAt: now,
      updatedAt: now,
      roundTripMs: 0,
      outputs: 0,
      lastError: '',
      text,
      inboundSeen: false,
    }
    activeSelfTest = probe
    debug('selftest', 'start', `id=${id.slice(0, 8)} mode=${mode} session=${targetSession || '(none)'} text="${responsePreview(text, 120)}"`)
    const domain = cfg.address.split('@')[1] || 'localhost'
    const messageId = `${Date.now()}.${randomUUID()}@${domain}`
    const subject = withSessionSubject(`Debug self-test (${mode}) ${id.slice(0, 8)}`, targetSession)
    const date = new Date(now).toUTCString()
    const outerDate = randomizedOuterDate(now)
    const idHeader = headerMessageId(messageId)
    const subjectHeader = encodeHeader(safeHeaderValue(subject, 1000))
    const inner = buildInnerMime({
      text: `OpenCode Autocrypt Bridge debug self-test (${mode})\nProbe: ${id}\n\n${text}`,
      headers: [
        `From: ${formatMailbox(cfg.displayName, cfg.address)}`,
        `To: <${cfg.address}>`,
        `Subject: ${subjectHeader}`,
        `Date: ${date}`,
        `Message-ID: ${idHeader}`,
        ...outerHeaderProtection({
          from: cfg.address,
          to: HIDDEN_RECIPIENTS,
          subjectHeader: OUTER_SUBJECT_PLACEHOLDER,
          date: outerDate,
          messageIdHeader: idHeader,
        }),
        `Autocrypt: ${autocryptHeader(cfg.address, identity.publicB64, cfg.key.preferEncryptMutual)}`,
        'Chat-Version: 1.0',
        `X-OpenCode-Debug-Probe: ${id}`,
        `X-OpenCode-Debug-Mode: ${mode}`,
      ],
      protectedHeaders: true,
    })
    let raw
    try {
      const armored = await encryptMimeImpl(inner.entity, identity, [identity.publicB64])
      const pgp = buildPgpMime(armored)
      raw = buildMail({
        cfg,
        to: cfg.address,
        subject: OUTER_SUBJECT_PLACEHOLDER,
        toHeader: HIDDEN_RECIPIENTS,
        messageId,
        date: outerDate,
        from: cfg.address,
        contentType: pgp.contentType,
        body: pgp.body,
        headers: [],
        chatVersion: false,
        bridgeMarker: false,
        includeThread: false,
      })
    } catch (error) {
      probe.state = 'failed'
      probe.lastError = String(error?.message || error).slice(0, 500)
      probe.updatedAt = Date.now()
      debug('selftest', 'encrypt-failed', `id=${id.slice(0, 8)} ${probe.lastError}`)
      throw new Error(`Self-test mail could not be encrypted: ${probe.lastError}`)
    }
    try {
      await sender.send(raw, cfg.address)
      probe.state = 'sent'
      probe.updatedAt = Date.now()
      debug('selftest', 'probe-sent', `id=${id.slice(0, 8)} mode=${mode} to=${cfg.address} messageId=${messageId} bytes=${raw.length}`)
    } catch (error) {
      probe.state = 'failed'
      probe.lastError = String(error?.message || error).slice(0, 500)
      probe.updatedAt = Date.now()
      debug('selftest', 'send-failed', `id=${id.slice(0, 8)} ${probe.lastError}`)
      throw new Error(`Self-test mail could not be sent: ${probe.lastError}`)
    }
    return { started: true, mode, probeID: id, sessionID: targetSession }
  }

  async function runEchoSelfTest(message) {
    const probe = activeSelfTest
    probe.state = 'echo-sending'
    probe.updatedAt = Date.now()
    const text = String(message.text || '').slice(0, 2_000)
    const result = await transmit({
      to: cfg.address,
      subject: `Re: ${message.subject || 'debug self-test'}`,
      inReplyTo: message.messageId,
      headers: [`X-OpenCode-Debug-Echo: ${probe.id}`, 'X-OpenCode-Notice: debug-selftest'],
      text: [
        `Autocrypt bridge debug echo received ${text.length} characters.`,
        '',
        text,
      ].join('\n'),
      encrypt: true,
      allowSelf: true,
      peerKey: identity.publicB64,
    })
    probe.outputs = (probe.outputs || 0) + 1
    probe.replyMessageId = result?.messageId || ''
    probe.replyAt = Date.now()
    probe.state = 'reply-sent'
    probe.updatedAt = probe.replyAt
    debug('selftest', 'echo-reply', `id=${probe.id.slice(0, 8)} messageId=${probe.replyMessageId} queued=${Boolean(result?.queued)}`)
  }

  /** Abort a session wait as soon as the bridge stops. */
  function waitForSession(sessionID) {
    return new Promise((resolve, reject) => {
      if (controller.signal.aborted) {
        reject(new Error('Bridge is stopping'))
        return
      }
      const onAbort = () => reject(new Error('Bridge is stopping'))
      controller.signal.addEventListener('abort', onAbort, { once: true })
      Promise.resolve()
        .then(() => ctx.session.wait({ sessionID }))
        .then(resolve, reject)
        .finally(() => controller.signal.removeEventListener('abort', onAbort))
    })
  }

  async function runSessionSelfTest(message) {
    const probe = activeSelfTest
    const sessionID = probe.sessionID
    if (!sessionID) throw new Error('No session for the session self-test')
    assertNotStopping()
    probe.state = 'session-running'
    probe.updatedAt = Date.now()
    const text = probe.text || String(message.text || '')
    const promptId = hashId(message.messageId)
    await enqueue(sessionID, async () => {
      const current = sessionStatus.get(sessionID)
      const wasBusy = inFlight.has(sessionID) || current === 'busy' || current === 'retry'
      inFlight.set(sessionID, Number(inFlight.get(sessionID) || 0) + 1)
      const finalSubject = withSessionSubject(`Re: Message from ${cfg.displayName}`, sessionID)
      const active = {
        from: cfg.address,
        sessionID,
        inReplyTo: message.messageId,
        subject: finalSubject,
        promptId,
        userMessageID: promptId,
        sendProgress: cfg.remote.progress !== false,
        startedAt: Date.now(),
        lastSentAt: Date.now(),
        acceptDeltas: !wasBusy,
        awaitingDelivery: wasBusy,
        text: '',
        sentLength: 0,
        sentWorking: false,
        activity: '',
        lastActivityLabel: '',
        timer: null,
        allowSelf: true,
        peerKey: identity.publicB64,
        debugSelfTest: probe.id,
      }
      registerProgress(active)
      try {
        debug('selftest', 'session-prompt', `id=${probe.id.slice(0, 8)} session=${sessionID} chars=${text.length} preview="${responsePreview(text, 120)}" busy=${wasBusy}`)
        assertNotStopping()
        const promptResult = await ctx.session.prompt({
          sessionID,
          id: promptId,
          text,
          delivery: wasBusy ? 'queue' : 'steer',
          metadata: {
            source: 'autocrypt-debug-selftest',
            from: cfg.address,
            messageId: message.messageId,
            sessionID,
          },
        })
        active.userMessageID = promptResult?.id || promptId
        const acceptedDelivery = promptResult?.delivery || (wasBusy ? 'queue' : 'steer')
        const queued = acceptedDelivery === 'queue'
        const waitsForDelivery = queued || (wasBusy && acceptedDelivery === 'steer')
        if (waitsForDelivery) {
          const delivered = deliveredInboxes.has(active.promptId) || deliveredInboxes.has(active.userMessageID)
          active.acceptDeltas = delivered
          active.awaitingDelivery = !delivered
          if (!delivered) active.text = ''
        } else {
          active.acceptDeltas = true
          active.awaitingDelivery = false
        }
        debug('selftest', 'session-accepted', `id=${probe.id.slice(0, 8)} userMessageID=${active.userMessageID} delivery=${acceptedDelivery} queued=${queued}`)
        await waitForSession(sessionID)
        debug('selftest', 'session-wait-done', `id=${probe.id.slice(0, 8)} session=${sessionID}`)
        const messages = await ctx.session.context({ sessionID })
        const index = messages.findIndex((entry) => entry.id === active.userMessageID)
        let end = messages.length
        if (index >= 0) {
          for (let i = index + 1; i < messages.length; i += 1) {
            if (messages[i]?.type === 'user') {
              end = i
              break
            }
          }
        }
        const assistantMessages = (index < 0 ? [] : messages.slice(index + 1, end))
          .filter((entry) => entry.type === 'assistant' && !entry.error)
        const replies = assistantMessages
          .flatMap((entry) => entry.content.filter((part) => part.type === 'text').map((part) => part.text))
          .join('\n\n')
          .trim()
        const sentProgress = Boolean(active.sentWorking || active.sentLength)
        const mailedText = active.text.slice(0, active.sentLength)
        const finalSource = replies || active.text
        const remaining = unreportedRemainder(finalSource, mailedText)
        const terminalText = remaining || (sentProgress ? `Completed in session ${sessionID}.` : '')
        debug('selftest', 'session-output', `id=${probe.id.slice(0, 8)} messages=${messages.length} assistant=${assistantMessages.length} replyChars=${replies.length} deltaChars=${active.text.length} mailedChars=${active.sentLength}`)
        if (!terminalText) throw new Error('Session produced no assistant text for the self-test')
        const result = await transmit({
          to: cfg.address,
          text: `[Debug self-test session ${sessionID}]\n\n${terminalText}`,
          inReplyTo: message.messageId,
          subject: active.subject,
          sessionID,
          headers: [`X-OpenCode-Debug-Result: ${probe.id}`, 'X-OpenCode-Notice: debug-selftest'],
          encrypt: true,
          allowSelf: true,
          peerKey: identity.publicB64,
        })
        probe.outputs = (probe.outputs || 0) + 1
        probe.replyMessageId = result?.messageId || ''
        probe.replyAt = Date.now()
        probe.state = 'reply-sent'
        probe.updatedAt = probe.replyAt
        debug('selftest', 'session-reply', `id=${probe.id.slice(0, 8)} messageId=${probe.replyMessageId} queued=${Boolean(result?.queued)} chars=${terminalText.length}`)
      } catch (error) {
        probe.state = 'failed'
        probe.lastError = String(error?.message || error).slice(0, 500)
        probe.updatedAt = Date.now()
        debug('selftest', 'session-failed', `id=${probe.id.slice(0, 8)} ${probe.lastError}`)
      } finally {
        unregisterProgress(active)
        const remainingCount = Math.max(0, Number(inFlight.get(sessionID) || 0) - 1)
        if (remainingCount > 0) {
          inFlight.set(sessionID, remainingCount)
        } else {
          inFlight.delete(sessionID)
          pruneMap(sessionStatus)
          sessionStatus.set(sessionID, 'idle')
          await flushPendingWatch(sessionID, [])
        }
      }
    })
  }

  async function handleSelfTestMail(raw) {
    if (!debugEnabled || !activeSelfTest) return false
    let headers
    try {
      headers = parseRawHeaders(raw)
    } catch {
      return false
    }
    const outerFrom = emailFromHeader(headers.get('from'))
    if (outerFrom !== cfg.address) return false
    const hasMarker = (candidate) => Boolean(
      candidate.get(DEBUG_PROBE_HEADER)
      || candidate.get(DEBUG_ECHO_HEADER)
      || candidate.get(DEBUG_RESULT_HEADER)
      || candidate.get(DEBUG_PROGRESS_HEADER),
    )
    if (!hasMarker(headers)) {
      // Delta Chat §5.3 puts custom headers in the encrypted inner part. Only
      // self-addressed encrypted mail can be a loopback probe; decrypt and
      // check the signature before trusting the inner marker.
      if (!isEncrypted(headers)) return false
      try {
        const armored = extractArmored(raw)
        if (!armored) return false
        const opened = await decryptMessage(armored, identity, identity.publicB64)
        if (!opened.signatureVerified) return false
        const innerHeaders = parseRawHeaders(opened.data)
        if (!hasMarker(innerHeaders)) return false
        headers = innerHeaders
      } catch {
        return false
      }
    }
    const probeHeader = String(headers.get(DEBUG_PROBE_HEADER) || '').trim()
    const echoHeader = String(headers.get(DEBUG_ECHO_HEADER) || '').trim()
    const resultHeader = String(headers.get(DEBUG_RESULT_HEADER) || '').trim()
    const progressHeader = String(headers.get(DEBUG_PROGRESS_HEADER) || '').trim()
    const probeId = probeHeader || echoHeader || resultHeader || progressHeader
    if (!probeId || probeId !== activeSelfTest.id) return false
    if (outerFrom !== cfg.address) {
      debug('selftest', 'reject-sender', `probe=${probeId.slice(0, 8)} from=${outerFrom || 'unknown'}`)
      return false
    }
    const kind = probeHeader ? 'probe' : (echoHeader ? 'echo' : (resultHeader ? 'result' : 'progress'))
    if ((kind === 'echo' || kind === 'result') && activeSelfTest.state !== 'reply-sent') {
      debug('selftest', 'ignore-reply', `probe=${probeId.slice(0, 8)} kind=${kind} state=${activeSelfTest.state}`)
      return true
    }
    if (kind === 'progress' && (
      activeSelfTest.mode !== 'session'
      || !['session-running', 'reply-sent'].includes(activeSelfTest.state)
    )) {
      return true
    }
    let message
    try {
      message = await parseIncoming(
        raw,
        cfg,
        identity,
        log,
        { fingerprint: selfFingerprint, keyB64: identity.publicB64 },
        identity.publicB64,
        { persistAttachments: false },
      )
    } catch (error) {
      debug('selftest', 'parse-failed', `probe=${probeId.slice(0, 8)} kind=${kind} ${error.message}`)
      if (kind === 'probe') {
        activeSelfTest.state = 'failed'
        activeSelfTest.lastError = String(error?.message || error).slice(0, 500)
        activeSelfTest.updatedAt = Date.now()
      }
      return true
    }
    if (!message.encrypted || !message.signatureVerified || message.from !== cfg.address) {
      debug('selftest', 'reject-message', `probe=${probeId.slice(0, 8)} kind=${kind} encrypted=${message.encrypted} signed=${message.signatureVerified} from=${message.from}`)
      return true
    }
    if (kind === 'progress') {
      debug('selftest', 'progress-received', `id=${probeId.slice(0, 8)} session=${activeSelfTest.sessionID} chars=${String(message.text || '').length} preview="${responsePreview(message.text, 120)}"`)
      return true
    }
    if (kind === 'probe') {
      if (activeSelfTest.state !== 'sent') {
        debug('selftest', 'ignore-probe', `probe=${probeId.slice(0, 8)} state=${activeSelfTest.state}`)
        return true
      }
      activeSelfTest.inboundSeen = true
      activeSelfTest.inboundAt = Date.now()
      activeSelfTest.inboundMessageId = message.messageId
      activeSelfTest.updatedAt = activeSelfTest.inboundAt
      debug('selftest', 'probe-received', `id=${probeId.slice(0, 8)} mode=${activeSelfTest.mode} encrypted=${message.encrypted} signed=${message.signatureVerified} subject="${responsePreview(message.subject, 120)}" text="${responsePreview(message.text, 120)}"`)
      const probe = activeSelfTest
      const fail = (error) => {
        if (!probe || probe !== activeSelfTest) return
        probe.state = 'failed'
        probe.lastError = String(error?.message || error).slice(0, 500)
        probe.updatedAt = Date.now()
        debug('selftest', 'failed', `id=${probeId.slice(0, 8)} ${probe.lastError}`)
      }
      if (probe.mode === 'echo') {
        try {
          await runEchoSelfTest(message)
        } catch (error) {
          fail(error)
        }
      } else {
        // A session run can take minutes; never block the IMAP loop on it.
        const task = runSessionSelfTest(message).catch((error) => fail(error))
        track(task)
      }
      return true
    }
    if (kind === 'echo' && activeSelfTest.mode !== 'echo') return true
    if (kind === 'result' && activeSelfTest.mode !== 'session') return true
    activeSelfTest.state = 'complete'
    activeSelfTest.completedAt = Date.now()
    activeSelfTest.updatedAt = activeSelfTest.completedAt
    activeSelfTest.roundTripMs = activeSelfTest.completedAt - activeSelfTest.startedAt
    activeSelfTest.outputs = Math.max(1, Number(activeSelfTest.outputs) || 0)
    activeSelfTest.lastError = ''
    debug('selftest', 'complete', `id=${probeId.slice(0, 8)} mode=${activeSelfTest.mode} kind=${kind} roundTripMs=${activeSelfTest.roundTripMs} outputs=${activeSelfTest.outputs} replyChars=${String(message.text || '').length} preview="${responsePreview(message.text, 120)}"`)
    return true
  }

  async function processIncoming(raw, options = {}) {
    const awaitPrompt = Boolean(options.awaitPrompt)
    if (leaseAttempted && !leaseHeld) return false
    if (retired || controller.signal.aborted) return true
    lastInboundSummary = rawInboundSummary(raw)
    debug('inbound', 'received', `bytes=${raw?.length || 0} summary="${responsePreview(lastInboundSummary, 160)}"`)
    let message
    let promptAccepted = false
    // A completed message clears its retry/quarantine record. Failures keep it
    // so bounded retries can advance deterministically.
    const done = async (value = true) => {
      if (value && message?.messageId) {
        delete state.data.retries[message.messageId]
        delete state.data.quarantine[message.messageId]
        await state.save()
      }
      return value
    }
    try {
      try {
        if (await handleSelfTestMail(raw)) return done()
      } catch (error) {
        log(`Debug self-test mail failed: ${error.message}`)
        return done()
      }
      try {
        if (await handleSecureJoinPubkey(raw)) return done()
      } catch (error) {
        log(`SecureJoin pubkey failed: ${error.message}`)
      }
      try {
        message = await parseIncoming(
          raw,
          cfg,
          identity,
          log,
          cfg.pinned,
          state.data.peers[cfg.pinned.contact]?.keydata,
          { persistAttachments: false },
        )
      } catch (error) {
        // Permanent rejections cannot be fixed by retrying; consuming them
        // keeps one malformed message from blocking the whole mailbox.
        debug('inbound', 'parse-rejected', error.message)
        log(`Rejected message: ${error.message}`)
        return done()
      }
      const from = String(message.from || '').toLowerCase()
      lastInboundSummary = formatInboundSummary(from, message.subject)
      debug(
        'inbound',
        'parsed',
        `from=${from} messageId=${message.messageId} subject="${responsePreview(message.subject, 160)}" `
          + `encrypted=${Boolean(message.encrypted)} signed=${Boolean(message.signatureVerified)} `
          + `receipt=${Boolean(message.wantsReceipt)} attachments=${message.attachments?.length || 0} `
          + `chars=${String(message.text || '').length} preview="${responsePreview(message.text, 120)}"`,
      )
      if (!from || !allowed(from)) {
        debug('inbound', 'rejected', `from=${from || 'unknown'} reason=not-pinned`)
        log(`Ignoring message from ${from || 'unknown'}`)
        return done()
      }
      if (cfg.remote.mode === 'securejoin' && state.data.handshake.secureJoin?.verified && !message.encrypted) {
        debug('inbound', 'rejected', `from=${from} reason=plaintext-after-securejoin`)
        log(`Ignoring plaintext from ${from}: encrypted-only mode is active after SecureJoin`)
        return done()
      }
      try {
        if (await handleSecureJoinContactConfirm(from, message)) return done()
      } catch (error) {
        log(`SecureJoin confirmation failed: ${error.message}`)
      }
      if (message.secureJoin?.step) {
        debug('inbound', 'ignored', `from=${from} reason=unaccepted-securejoin-step step=${message.secureJoin.step}`)
        log(`Ignoring unaccepted SecureJoin step ${message.secureJoin.step}`)
        return done()
      }
      if (cfg.remote.mode === 'securejoin' && !state.data.handshake.verified) {
        debug('inbound', 'ignored', `from=${from} reason=awaiting-securejoin-verification`)
        log(`Ignoring ${from}: waiting for SecureJoin verification`)
        return done()
      }
      // MDNs are idempotent and must survive a rescan even after their message
      // id was marked seen, so old receipts can be backfilled after a parser fix.
      if (message.mdn && !message.keyupdate) {
        await handleReadReceipt(from, message.mdn)
        return done()
      }
      if (seenBefore(message.messageId)) {
        debug('inbound', 'duplicate', `messageId=${message.messageId}`)
        delete state.data.retries[message.messageId]
        delete state.data.quarantine[message.messageId]
        await state.save()
        return done()
      }
      const retry = state.data.retries[message.messageId]
      if (retry && Number(retry.nextAt || 0) > Date.now()) {
        debug('inbound', 'retry-wait', `messageId=${message.messageId} nextAt=${new Date(Number(retry.nextAt)).toISOString()}`)
        log(`Waiting to retry inbound message ${message.messageId}`)
        return done(false)
      }
      await markSeen(message.messageId)

      const command = parseSessionCommand(message.text)
      debug(
        'inbound',
        command ? 'command' : 'prompt',
        command
          ? `command=${command.command} argument="${responsePreview(command.argument, 80)}" restChars=${String(command.rest || '').length}`
          : `chars=${String(message.text || '').length} preview="${responsePreview(message.text, 120)}"`,
      )
      const { establishedNow } = await learnPeer(from, message.autocrypt)
      if (message.gossip?.length) await learnGossip(from, message.gossip, message.autocrypt)
      if (message.wantsReceipt) {
        try {
          await sendReadReceipt(message.receiptTarget || from, message.messageId)
        } catch (error) {
          log(`Could not send read receipt: ${error.message}`)
        }
      }
      if (message.keyupdate) {
        debug('inbound', 'keyupdate', `from=${from} messageId=${message.messageId}`)
        log(`Processed keyupdate from ${from}`)
        return done()
      }
      if (command && DECISION_COMMANDS.has(command.command)) {
        await answerDecision(from, message, command)
        return done()
      }
      if (command?.command === 'answer') {
        await answerQuestion(from, message, command)
        return done()
      }
      let resolution
      try {
        resolution = await resolveInboundSession(from, message, command)
      } catch (error) {
        log(`Session command failed: ${error.message}`)
        const fallback = await sessionFor(from)
        await rememberThread(message.messageId, fallback, from)
        await sendCommandReply(from, message, fallback, `Error: ${error.message}`, 'error')
        return done()
      }
      const sessionID = resolution.sessionID
      debug(
        'routing',
        'resolved',
        `messageId=${message.messageId} session=${sessionID || '(none)'} reason=${resolution.reason || ''} `
          + `subjectMarker="${sessionFromSubject(message.subject)}" inReplyTo="${message.inReplyTo || ''}"`,
      )
      await rememberThread(message.messageId, sessionID, from)

      if (establishedNow && sessionID) {
        try {
          await maybeSendWelcome(from, message, sessionID)
        } catch (error) {
          log(`Could not send welcome mail: ${error.message}`)
        }
      }

      if (command && LOCAL_ONLY_COMMANDS.has(command.command)) {
        if (emailDisabled() && !['sessions', 'help', 'status', 'unwatch', 'new', 'default'].includes(command.command)) {
          await sendCommandReply(from, message, '', 'Email bridge is disabled; use !use <session> or bind a session locally.', 'disabled')
          return done()
        }
        const catalog = await listSessions()
        const local = await localCommandReply(from, message, command, catalog, sessionID, resolution)
        const reply = local && typeof local === 'object' ? local : { text: String(local ?? '') }
        const replySessionID = reply.sessionID === undefined ? sessionID : String(reply.sessionID || '')
        if (replySessionID !== sessionID) await rememberThread(message.messageId, replySessionID, from)
        debug('command', command.command, `session=${replySessionID || '(none)'} chars=${reply.text.length} preview="${responsePreview(reply.text, 120)}"`)
        await sendCommandReply(from, message, replySessionID, reply.text)
        return done()
      }
      if (command?.command === 'use' && !command.rest) {
        await sendCommandReply(from, message, sessionID, `${resolution.note || `Using session ${sessionID}`}.\n\nFurther replies in this subject stay in this session.`)
        return done()
      }
      if (command?.command === 'use') {
        // `!use <id> question` switches the thread and asks in one email.
        command.rest = `${resolution.note || `Using session ${sessionID}`}\n\n${command.rest}`
      }
      if (!sessionID) {
        await sendCommandReply(from, message, '', resolution.note || 'Email bridge is disabled; use !use <session> to re-enable it', 'session-disabled')
        return done()
      }
      const forcedDelivery = command?.command === 'queue'
        ? 'queue'
        : command?.command === 'steer'
          ? 'steer'
          : ''
      if (forcedDelivery && !command.rest) {
        await sendCommandReply(from, message, sessionID, `Usage: !${command.command} <instruction>`, 'error')
        return done()
      }

      // Persist attachments only for a prompt that passed sender, pin,
      // verification, dedupe and command gates.
      const attachments = message.attachments.length
        ? await saveInboundAttachments(cfg, message.attachments, message.messageId, log)
        : []

      const runPrompt = async () => {
        let promptAccepted = false
        const current = sessionStatus.get(sessionID)
        const wasBusy = inFlight.has(sessionID) || current === 'busy' || current === 'retry'
        const delivery = forcedDelivery || (wasBusy ? 'queue' : 'steer')
        inFlight.set(sessionID, Number(inFlight.get(sessionID) || 0) + 1)
        const files = attachments.map((attachment) => ({
          uri: attachment.uri,
          name: attachment.filename,
          description: attachment.description,
        }))
        const promptId = hashId(message.messageId)
        const finalSubject = withSessionSubject(`Re: Message from ${cfg.displayName}`, sessionID)
        // Allocate the buffer before prompt(): real delta events can arrive
        // while prompt() is still awaiting, and those are otherwise lost.
        const active = {
          from,
          sessionID,
          inReplyTo: message.messageId,
          // Progressive and final mails share one subject and thread.
          subject: finalSubject,
          promptId,
          userMessageID: promptId,
          sendProgress: cfg.remote.progress !== false,
          startedAt: Date.now(),
          lastSentAt: Date.now(),
          // A busy steer joins an already-running stream; wait until OpenCode
          // actually delivers it before routing new deltas here. A queue item
          // always waits for delivery. An idle prompt accepts deltas at once.
          acceptDeltas: delivery !== 'queue' && !(wasBusy && delivery === 'steer'),
          awaitingDelivery: delivery === 'queue' || (wasBusy && delivery === 'steer'),
          text: '',
          sentLength: 0,
          sentWorking: false,
          activity: '',
          lastActivityLabel: '',
          timer: null,
        }
        registerProgress(active)
        try {
          // Only the email body is user input. Routing/sender metadata lives in
          // the structured `metadata` field so it can never be echoed back into
          // the conversation and mistaken for something the contact wrote.
          const text = command?.rest || message.text || '(message contained no plain text)'
          debug(
            'session',
            'prompt',
            `session=${sessionID} promptId=${promptId} chars=${String(text || '').length} attachments=${files.length} `
              + `busy=${wasBusy} delivery=${delivery} command=${command?.command || ''} preview="${responsePreview(text, 120)}"`,
          )
          assertNotStopping()
          const promptResult = await ctx.session.prompt({
            sessionID,
            id: promptId,
            text,
            ...(files.length ? { files } : {}),
            delivery,
            metadata: {
              source: 'autocrypt-email',
              from,
              fromName: message.fromName,
              messageId: message.messageId,
              sessionID,
              note: resolution.note,
              attachments: attachments.map((a) => a.filename),
            },
          })
          // Once accepted, a later failure must not cause a duplicate prompt.
          promptAccepted = true
          active.userMessageID = promptResult?.id || promptId
          const acceptedDelivery = promptResult?.delivery || delivery
          const queued = acceptedDelivery === 'queue'
          const waitsForDelivery = queued || (wasBusy && acceptedDelivery === 'steer')
          if (waitsForDelivery) {
            const delivered = deliveredInboxes.has(active.promptId) || deliveredInboxes.has(active.userMessageID)
            active.acceptDeltas = delivered
            active.awaitingDelivery = !delivered
            if (!delivered) active.text = ''
          } else {
            active.acceptDeltas = true
            active.awaitingDelivery = false
          }
          debug(
            'session',
            'prompt-accepted',
            `session=${sessionID} userMessageID=${active.userMessageID} requested=${delivery} delivery=${promptResult?.delivery || ''} queued=${queued}`,
          )
          if (queued) {
            const acknowledgement = command?.command === 'queue'
              ? `Instruction queued for session ${sessionID}. You will receive one answer when it completes.`
              : `Session ${sessionID} is busy; your prompt was queued. You will receive one answer when it completes.`
            await sendCommandReply(from, message, sessionID, acknowledgement)
          } else if (command?.command === 'steer' && wasBusy) {
            await sendCommandReply(
              from,
              message,
              sessionID,
              `Instruction steered into session ${sessionID}. It will be applied before the agent's next model call; you will receive one answer when the run finishes.`,
            )
          }
          try {
            await ctx.session.wait({ sessionID })
            debug('session', 'wait-done', `session=${sessionID} userMessageID=${active.userMessageID}`)
            const messages = await ctx.session.context({ sessionID })
            const index = messages.findIndex((entry) => entry.id === active.userMessageID)
            let end = messages.length
            if (index >= 0) {
              for (let i = index + 1; i < messages.length; i += 1) {
                if (messages[i]?.type === 'user') {
                  end = i
                  break
                }
              }
            }
            const assistantMessages = (index < 0 ? [] : messages.slice(index + 1, end))
              .filter((entry) => entry.type === 'assistant' && !entry.error)
            const replies = assistantMessages
              .flatMap((entry) => entry.content.filter((part) => part.type === 'text').map((part) => part.text))
              .join('\n\n')
              .trim()
            const sentProgress = Boolean(active.sentWorking || active.sentLength)
            // Only the prefix actually mailed may be dropped. Later deltas that
            // arrived inside the throttle window are still unsent.
            const mailedText = active.text.slice(0, active.sentLength)
            // A run can stop for a question/permission before the assistant
            // message is committed to the session context. In that case the
            // streamed deltas are the only copy of the leading output, so prefer
            // them over the (possibly empty) context replies.
            // Committed assistant output for this prompt is authoritative. The
            // streamed buffer is only a fallback when a run stops before the
            // assistant message is committed (question/permission).
            const finalSource = replies || active.text
            const remaining = unreportedRemainder(finalSource, mailedText)
            const attachments = await attachmentsFromSession(assistantMessages, sessionID)
            const terminalText = remaining || (sentProgress ? `Completed in session ${sessionID}.` : '')
            debug(
              'session',
              'output',
              `session=${sessionID} messages=${messages.length} assistant=${assistantMessages.length} `
                + `replyChars=${replies.length} deltaChars=${active.text.length} mailedChars=${active.sentLength} `
                + `remaining=${remaining.length} attachments=${attachments.length} preview="${responsePreview(terminalText, 120)}"`,
            )
            if (terminalText || attachments.length) {
              await transmit({
                to: from,
                text: terminalText,
                attachments,
                inReplyTo: message.messageId,
                subject: active.subject,
                sessionID,
              })
            } else {
              log(`No assistant text to send to ${from}`)
            }
          } finally {
            unregisterProgress(active)
          }
        } catch (error) {
          debug('inbound', 'failed', `messageId=${message?.messageId || ''} promptAccepted=${promptAccepted} error=${error?.message || error}`)
          if (message?.messageId && !promptAccepted) await unmarkSeen(message.messageId)
          log(`Inbound mail failed: ${error.message}`)
          // Malformed mail can never succeed on retry and would block the mailbox.
          // A prompt that was already accepted must not be submitted twice either.
          if (!message || promptAccepted) return true
          await recordInboundFailure(message, error)
          return false
        } finally {
          unregisterProgress(active)
          const remainingCount = Math.max(0, Number(inFlight.get(sessionID) || 0) - 1)
          if (remainingCount > 0) {
            inFlight.set(sessionID, remainingCount)
          } else {
            inFlight.delete(sessionID)
            pruneMap(sessionStatus)
            sessionStatus.set(sessionID, 'idle')
            await flushPendingWatch(sessionID, [from])
          }
        }
        return true
      }
      const promptTask = runPrompt()
      if (awaitPrompt) {
        const ok = await promptTask
        return ok ? await done() : false
      }
      track(promptTask)
      return done()
    } catch (error) {
      debug('inbound', 'failed', `messageId=${message?.messageId || ''} promptAccepted=${promptAccepted} error=${error?.message || error}`)
      if (message?.messageId && !promptAccepted) await unmarkSeen(message.messageId)
      log(`Inbound mail failed: ${error.message}`)
      // Malformed mail can never succeed on retry and would block the mailbox.
      // A prompt that was already accepted must not be submitted twice either.
      if (!message || promptAccepted) return done()
      return await recordInboundFailure(message, error)
    }
  }
  async function rescanInbox() {
    assertLeaseOwner()
    const rescan = options.rescanMailbox || rescanMailbox
    const result = await rescan(
      cfg,
      store,
      handle,
      log,
      controller.signal,
      undefined,
      (event, detail) => debug('imap-rescan', event, detail),
    )
    log(`Rescanned ${result.total} mailbox message(s); handled ${result.processed}`)
    onStatus(await getStatus())
    return getStatus()
  }

  async function resetContact() {
    assertLeaseOwner()
    delete state.data.peers[cfg.pinned.contact]
    state.data.handshake = { phase: 'idle', established: false, verified: false, lastError: '' }
    state.data.outbox = []
    await state.save()
    onStatus(await getStatus())
    return getStatus()
  }

  function assertLeaseOwner() {
    if (leaseAttempted && !leaseHeld) {
      throw new Error(`Another Autocrypt bridge is already handling ${cfg.imap.mailbox}`)
    }
  }

  function assertNotStopping() {
    if (retired || controller.signal.aborted) throw new Error('Bridge is stopping')
    assertLeaseOwner()
  }

  async function readLease() {
    // Propagate storage failures: treating an unreadable lease as free would
    // let a second bridge steal a mailbox another process is still serving.
    return normalizeLease(await ctx.storage.get(LEASE_KEY))
  }

  async function acquireLease() {
    const current = await readLease()
    if (current && current.owner && current.owner !== leaseOwner && Date.now() - current.renewedAt < leaseTtlMs) return false
    const now = Date.now()
    await ctx.storage.set(LEASE_KEY, {
      owner: leaseOwner,
      pid: process.pid || 0,
      address: cfg.address,
      mailbox: cfg.imap.mailbox,
      acquiredAt: now,
      renewedAt: now,
    })
    // get/set is not an atomic compare-and-swap. Confirm after a short delay so
    // two simultaneous starters cannot both believe they own the mailbox.
    await sleep(leaseConfirmMs)
    const confirmed = await readLease()
    return confirmed?.owner === leaseOwner
  }

  async function releaseLease(force = false) {
    if (!leaseHeld && !force) return
    leaseHeld = false
    try {
      const current = await readLease()
      // Storage treats null as "no change" on some backends, so write an
      // explicit released marker that the next starter can claim immediately.
      if (current?.owner === leaseOwner) {
        const now = Date.now()
        await ctx.storage.set(LEASE_KEY, { owner: '', renewedAt: now, releasedAt: now })
      }
    } catch (error) {
      log(`Could not release mail lease: ${error.message}`)
    }
  }

  async function haltBridge({ reason = '', release = true } = {}) {
    if (retired || halting) return
    halting = true
    started = false
    retired = true
    if (reason) state.data.handshake.lastError = reason
    let finalStatus
    try {
      finalStatus = await getStatus()
    } catch (error) {
      log(`Final status failed: ${error.message}`)
      finalStatus = { running: false }
    }
    controller.abort()
    const held = leaseHeld
    allowFinalSaves = Boolean(release && held)
    leaseHeld = false
    if (leaseTimer) clearInterval(leaseTimer)
    leaseTimer = null
    if (outboxTimer) clearInterval(outboxTimer)
    outboxTimer = null
    for (const timer of watchRechecks.values()) clearTimeout(timer)
    watchRechecks.clear()
    for (const timer of questionReplyTimers.values()) clearTimeout(timer)
    questionReplyTimers.clear()
    pendingWatch.clear()
    for (const list of progress.values()) {
      for (const active of list) {
        if (active?.timer) clearInterval(active.timer)
      }
    }
    progress.clear()
    void Promise.resolve(finalStatus).then(onStatus).catch((error) => log(`Status event failed: ${error.message}`))
    // Abort plus the retired guards stop new work immediately. Give any
    // already-running task a short bounded chance to settle before the next
    // bridge generation reads the same persisted state or lease.
    let deadline
    try {
      await Promise.race([
        Promise.allSettled([...tasks]),
        new Promise((resolve) => { deadline = setTimeout(resolve, STOP_SETTLE_MS) }),
      ])
    } finally {
      if (deadline) clearTimeout(deadline)
    }
    allowFinalSaves = false
    if (release && held) await releaseLease(true)
    log(release ? 'Stopped' : `Stopped: ${reason || 'mail lease lost'}`)
  }

  async function renewLease() {
    if (!leaseHeld || retired || controller.signal.aborted) return
    const current = await readLease()
    if (!leaseHeld || retired || controller.signal.aborted) return
    if (!current || current.owner !== leaseOwner) {
      track(haltBridge({
        reason: `Another Autocrypt bridge is already handling ${cfg.imap.mailbox}`,
        release: false,
      })).catch((error) => log(`Mail lease loss cleanup failed: ${error.message}`))
      return
    }
    current.renewedAt = Date.now()
    await ctx.storage.set(LEASE_KEY, current)
  }

  function startLeaseHeartbeat() {
    if (leaseTimer) return
    leaseTimer = setInterval(() => {
      track(renewLease()).catch((error) => log(`Mail lease renewal failed: ${error.message}`))
    }, leaseHeartbeatMs)
    leaseTimer.unref?.()
  }

  async function beginStart() {
    if (started || retired) return started
    leaseAttempted = true
    try {
      if (!await acquireLease()) {
        const reason = `Another Autocrypt bridge is already handling ${cfg.imap.mailbox}`
        state.data.handshake.lastError = reason
        log(reason)
        void getStatus().then(onStatus).catch((error) => log(`Status event failed: ${error.message}`))
        return false
      }
    } catch (error) {
      const reason = `Could not claim mail lease: ${error.message}`
      state.data.handshake.lastError = reason
      log(reason)
      void getStatus().then(onStatus).catch((error) => log(`Status event failed: ${error.message}`))
      return false
    }
    leaseHeld = true
    try {
      await state.save()
    } catch (error) {
      leaseHeld = false
      await releaseLease(true)
      const reason = `Could not save bridge state: ${error.message}`
      state.data.handshake.lastError = reason
      log(reason)
      void getStatus().then(onStatus).catch((statusError) => log(`Status event failed: ${statusError.message}`))
      return false
    }
    for (const watch of Object.values(state.data.watches || {})) {
      if (watch?.sessionID) await baselineWatch(watch.sessionID)
    }
    started = true
    startLeaseHeartbeat()
    log(`Listening for Autocrypt mail at ${cfg.address} (${cfg.imap.mailbox})`)
    startEvents()
    startOutbox()
    imapTask = track(imapLoop(
      cfg,
      store,
      handle,
      controller.signal,
      log,
      undefined,
      recordMailDiagnostic,
      (event, detail) => debug('imap', event, detail),
    ))
    Promise.resolve(imapTask).catch((error) => {
      if (!controller.signal.aborted) log(`Mail loop stopped: ${error.message}`)
    })
    if (cfg.remote.mode === 'autocrypt' && cfg.pinned.contact && !state.data.peers[cfg.pinned.contact]?.keydata) {
      const last = Number(state.data.meta.autocryptBootstrapAt || 0)
      if (!last || Date.now() - last > 24 * 60 * 60 * 1000) {
        state.data.meta.autocryptBootstrapAt = Date.now()
        void state.save()
        const bootstrap = track(startAutocryptHandshake(true))
        Promise.resolve(bootstrap).catch((error) => log(`Contact bootstrap failed: ${error.message}`))
      }
    }
    void getStatus().then(onStatus).catch((error) => log(`Status event failed: ${error.message}`))
    return true
  }

  // Serialize inbound processing across the live IDLE loop and rescan RPC so
  // two paths can never pass seenBefore/markSeen or prompt the same mail twice.
  let mailboxChain = Promise.resolve()
  function handle(raw) {
    // Live IMAP/rescan only waits until an inbound mail has been routed and its
    // prompt accepted/scheduled, so remote controls remain responsive during a
    // long running session. Tests use the exposed awaitPrompt path below.
    const next = mailboxChain.then(() => processIncoming(raw), () => processIncoming(raw))
    mailboxChain = next.catch(() => {})
    return next
  }

  return {
    start() {
      if (startPromise) return startPromise
      startPromise = beginStart().finally(() => { startPromise = null })
      return startPromise
    },
    async stop() {
      await haltBridge()
    },
    // Exposed for tests and for local loopback checks against a real mail server.
    process: (raw) => processIncoming(raw, { awaitPrompt: true }),
    processEvent: handleEvent,
    flushOutbox,
    confirmQuestionReply,
    getStatus,
    startSecureJoin,
    cancelSecureJoin,
    async startHandshake() {
      if (cfg.remote.mode !== 'autocrypt') {
        throw new Error('Autocrypt request is only available in Autocrypt remote mode')
      }
      return startAutocryptHandshake(true)
    },
    rescanInbox,
    resetContact,
    listSessions,
    bindSession,
    createAndBindSession,
    sendFile,
    getDebugLog,
    clearDebugLog,
    runSelfTest,
    getIdentity: () => identity,
  }
}
