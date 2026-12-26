import { readFileSync } from 'node:fs'
import path from 'node:path'
import { normalizeFingerprint, parseInviteUrl, publicKeyToBase64, redactInviteUrl, safeAddress } from './headers.js'
import { normalizeHost, positiveInteger } from './values.js'

export { normalizeHost, positiveInteger }

const PREFIX = 'opencode-autocrypt-bridge:'

function pick(...values) {
  for (const value of values) {
    if (value !== undefined && value !== null && value !== '') return value
  }
  return values.length ? values[values.length - 1] : undefined
}

const integer = positiveInteger

function boolean(value, fallback) {
  if (value === undefined || value === null || value === '') return fallback
  if (typeof value === 'boolean') return value
  const text = String(value).trim().toLowerCase()
  if (['1', 'true', 'yes', 'on'].includes(text)) return true
  if (['0', 'false', 'no', 'off'].includes(text)) return false
  throw new Error(`${PREFIX} invalid boolean value: ${JSON.stringify(String(value))}`)
}

/**
 * Transport-only configuration. The mail-test RPC uses this directly so it
 * can verify IMAP/SMTP before the pinned contact has been entered.
 */
export function loadMailConfig(options = {}, env = process.env) {
  const get = (key, envKey, fallback) => pick(options[key], env[envKey], fallback)
  const address = String(get('address', 'AC_ADDRESS', '')).trim().toLowerCase()
  const displayName = String(get('displayName', 'AC_DISPLAY_NAME', address.split('@')[0] || 'opencode'))
  const verifyCertificate = boolean(get('verifyCertificate', 'AC_VERIFY_CERTIFICATE'), true)
  const envAddress = String(env.AC_ADDRESS || '').trim().toLowerCase()

  const imapHost = normalizeHost(get('imapHost', 'AC_IMAP_HOST', ''))
  const imapPort = integer(get('imapPort', 'AC_IMAP_PORT'), 993)
  const imapSecurity = String(get('imapSecurity', 'AC_IMAP_SECURITY', 'tls')).trim().toLowerCase()
  const imapUser = String(get('imapUser', 'AC_IMAP_USER', address))
  if (!['tls', 'starttls', 'plain'].includes(imapSecurity)) {
    throw new Error(`${PREFIX} imapSecurity must be tls, starttls or plain`)
  }
  if (imapPort < 1 || imapPort > 65_535) throw new Error(`${PREFIX} imapPort must be 1-65535`)
  // An environment password is a credential for the environment's mail
  // destination. Do not let a different GUI/RPC destination inherit it.
  const envImapHost = normalizeHost(env.AC_IMAP_HOST || '')
  const envImapPort = integer(env.AC_IMAP_PORT, 993)
  const envImapSecurity = String(env.AC_IMAP_SECURITY || 'tls').trim().toLowerCase()
  const envImapUser = String(env.AC_IMAP_USER || envAddress || '')
  const envImapPassword = String(env.AC_IMAP_PASSWORD || '')
  const useEnvImapPassword = Boolean(
    envImapPassword && envImapHost
    && imapHost === envImapHost
    && imapPort === envImapPort
    && imapSecurity === envImapSecurity
    && (!envImapUser || imapUser === envImapUser),
  )

  const smtpHost = normalizeHost(get('smtpHost', 'AC_SMTP_HOST', ''))
  const smtpPort = integer(get('smtpPort', 'AC_SMTP_PORT'), 465)
  const smtpSecurity = String(get('smtpSecurity', 'AC_SMTP_SECURITY', 'tls')).trim().toLowerCase()
  const smtpUser = String(get('smtpUser', 'AC_SMTP_USER', address))
  if (!['tls', 'starttls', 'plain'].includes(smtpSecurity)) {
    throw new Error(`${PREFIX} smtpSecurity must be tls, starttls or plain`)
  }
  if (smtpPort < 1 || smtpPort > 65_535) throw new Error(`${PREFIX} smtpPort must be 1-65535`)
  const envSmtpHost = normalizeHost(env.AC_SMTP_HOST || '')
  const envSmtpPort = integer(env.AC_SMTP_PORT, 465)
  const envSmtpSecurity = String(env.AC_SMTP_SECURITY || 'tls').trim().toLowerCase()
  const envSmtpUser = String(env.AC_SMTP_USER || envAddress || '')
  const envSmtpPassword = String(env.AC_SMTP_PASSWORD || '')
  const useEnvSmtpPassword = Boolean(
    envSmtpPassword && envSmtpHost
    && smtpHost === envSmtpHost
    && smtpPort === envSmtpPort
    && smtpSecurity === envSmtpSecurity
    && (!envSmtpUser || smtpUser === envSmtpUser),
  )

  return {
    address,
    displayName,
    imap: {
      host: imapHost,
      port: imapPort,
      security: imapSecurity,
      user: imapUser,
      password: String(pick(options.imapPassword, useEnvImapPassword ? envImapPassword : '', '')),
      mailbox: String(get('imapMailbox', 'AC_IMAP_MAILBOX', 'INBOX')),
      pollIntervalMs: integer(get('pollIntervalMs', 'AC_POLL_INTERVAL_MS'), 30_000),
      verifyCertificate,
      deleteAfterRead: boolean(get('deleteAfterRead', 'AC_DELETE_AFTER_READ'), false),
    },
    smtp: {
      host: smtpHost,
      port: smtpPort,
      security: smtpSecurity,
      user: smtpUser,
      password: String(pick(options.smtpPassword, useEnvSmtpPassword ? envSmtpPassword : '', '')),
      verifyCertificate,
    },
    maxMessageBytes: integer(get('maxMessageBytes', 'AC_MAX_MESSAGE_BYTES'), 20 * 1024 * 1024),
    maxAttachmentBytes: integer(get('maxAttachmentBytes', 'AC_MAX_ATTACHMENT_BYTES'), 10 * 1024 * 1024),
  }
}

/**
 * Full bridge configuration. Options come first, then environment variables.
 * This mirrors the pattern used by opencode-email-notify / opencode-email-sync.
 */
export function loadConfig(options = {}, env = process.env) {
  const get = (key, envKey, fallback) => pick(options[key], env[envKey], fallback)
  const base = loadMailConfig(options, env)
  const { address } = base

  // A SecureJoin invite URL comes from the pinned contact. It is stored locally
  // with its auth code so the bridge can join; no network request is made.
  const inviteUrl = String(pick(options.inviteUrl, env.AC_INVITE_URL, ''))
  let invite
  if (inviteUrl) {
    try {
      invite = parseInviteUrl(inviteUrl)
    } catch (error) {
      throw new Error(`${PREFIX} invalid invite URL: ${error.message}`)
    }
  }

  // The pinned gate is mandatory. Invite-based modes may supply the pinned
  // values; explicit pinned settings still win and must agree.
  const pinnedContactRaw = String(get('pinnedContact', 'AC_PINNED_CONTACT', invite?.address || '')).trim().toLowerCase()
  if (!pinnedContactRaw) {
    throw new Error(`${PREFIX} pinnedContact is required; it is the only address allowed to drive OpenCode`)
  }
  let pinnedContact
  try {
    pinnedContact = safeAddress(pinnedContactRaw)
  } catch {
    throw new Error(`${PREFIX} pinnedContact must be a single email address`)
  }
  const explicitFingerprint = String(pick(
    options.pinnedFingerprint,
    options.pinnedContactFingerprint,
    env.AC_PINNED_FINGERPRINT,
    env.AC_PINNED_CONTACT_FINGERPRINT,
    '',
  ))
  const pinnedFingerprintSource = explicitFingerprint || invite?.fingerprint || ''
  let pinnedKeySource = String(get('pinnedContactKey', 'AC_PINNED_CONTACT_KEY', ''))
  const pinnedKeyFile = String(get('pinnedContactKeyFile', 'AC_PINNED_CONTACT_KEY_FILE', ''))
  if (pinnedKeyFile && !pinnedKeySource) {
    try {
      pinnedKeySource = readFileSync(pinnedKeyFile, 'utf8')
    } catch (error) {
      throw new Error(`${PREFIX} cannot read AC_PINNED_CONTACT_KEY_FILE: ${error.message}`)
    }
  }
  if (!pinnedFingerprintSource) {
    throw new Error(`${PREFIX} pinnedContact requires pinnedFingerprint`)
  }
  const pinnedFingerprint = normalizeFingerprint(pinnedFingerprintSource)
  const pinnedKeyB64 = publicKeyToBase64(pinnedKeySource)

  if (invite) {
    if (invite.fingerprint !== pinnedFingerprint) {
      throw new Error(`${PREFIX} invite fingerprint does not match pinnedFingerprint`)
    }
    if (invite.address && invite.address !== pinnedContact) {
      throw new Error(`${PREFIX} invite address does not match pinnedContact`)
    }
    if (invite.groupID || invite.groupName || invite.broadcastName) {
      throw new Error(`${PREFIX} group and broadcast invites are not supported; use a contact invite`)
    }
  }

  // SecureJoin parameters can come from the invite URL or be entered directly.
  // The bridge is the joiner: the inviter is always the pinned contact.
  const secureJoin = {
    auth: String(get('secureJoinAuth', 'AC_SECURE_JOIN_AUTH', invite?.auth || '')).trim(),
    inviteNumber: String(get('secureJoinInviteNumber', 'AC_SECURE_JOIN_INVITE_NUMBER', invite?.inviteNumber || '')).trim(),
    name: String(get('secureJoinName', 'AC_SECURE_JOIN_NAME', invite?.name || '')).trim(),
    version: String(get('secureJoinVersion', 'AC_SECURE_JOIN_VERSION', invite?.version || '3')).trim() || '3',
    relays: String(get('secureJoinRelays', 'AC_SECURE_JOIN_RELAYS', invite?.relays || '')).trim(),
  }

  const cfg = {
    ...base,
    allowedContacts: [pinnedContact],
    pinned: {
      contact: pinnedContact,
      fingerprint: pinnedFingerprint,
      // Optional bootstrap key: it must match the pinned fingerprint and lets
      // the first encrypted acknowledgement be sent before key learning.
      keyB64: pinnedKeyB64,
      requireEncrypted: boolean(get('requireEncrypted', 'AC_REQUIRE_ENCRYPTED'), false),
      inviteUrl: redactInviteUrl(inviteUrl),
      invite,
      secureJoin,
    },
    // Email remote controls. High-risk approvals stay off by default: the
    // bridge must never become a remote shell.
    remote: {
      // SecureJoin joins the pinned contact's invite (any OpenPGP client that
      // speaks SecureJoin v3); Autocrypt is the legacy key-discovery mode.
      mode: String(get('remoteMode', 'AC_REMOTE_MODE', 'securejoin')).toLowerCase(),
      decisions: boolean(get('emailDecisions', 'AC_EMAIL_DECISIONS'), true),
      highRiskDecisions: boolean(get('emailHighRiskDecisions', 'AC_EMAIL_HIGH_RISK_DECISIONS'), false),
      questions: boolean(get('emailQuestions', 'AC_EMAIL_QUESTIONS'), true),
      peek: boolean(get('emailPeek', 'AC_EMAIL_PEEK'), true),
      tail: boolean(get('emailTail', 'AC_EMAIL_TAIL'), true),
      sendFiles: boolean(get('emailSendFiles', 'AC_EMAIL_SEND_FILES'), true),
      watch: boolean(get('emailWatch', 'AC_EMAIL_WATCH'), true),
      readReceipts: boolean(get('emailReadReceipts', 'AC_EMAIL_READ_RECEIPTS'), true),
      // Progressive text while the agent works. Throttled well below the
      // provider's practical ~220 messages/hour ceiling.
      progress: boolean(get('emailProgress', 'AC_EMAIL_PROGRESS'), true),
      progressIntervalMs: Math.max(5_000, integer(
        get('emailProgressIntervalMs', 'AC_EMAIL_PROGRESS_INTERVAL_MS'),
        20_000,
      )),
    },
    attachmentDir: path.resolve(String(get('attachmentDir', 'AC_ATTACHMENT_DIR', path.join('.opencode', 'autocrypt-attachments')))),
    // Local-only tracing and loopback self-tests. Debug never changes mail
    // routing or trust; probes are only accepted for one-time nonces created by
    // this running bridge and addressed from the bridge's own account.
    debug: boolean(get('debugMode', 'AC_DEBUG'), false),
    key: {
      privateKeyArmored: String(get('privateKeyArmored', 'AC_PRIVATE_KEY', '')),
      privateKeyFile: String(get('privateKeyFile', 'AC_PRIVATE_KEY_FILE', '')),
      passphrase: String(get('keyPassphrase', 'AC_KEY_PASSPHRASE', '')),
      generate: boolean(get('generateKey', 'AC_GENERATE_KEY'), true),
      preferEncryptMutual: boolean(get('preferEncryptMutual', 'AC_PREFER_ENCRYPT_MUTUAL'), true),
    },
  }

  const missing = []
  if (!cfg.address) missing.push('address')
  if (!cfg.imap.host) missing.push('imapHost')
  if (!cfg.imap.password) missing.push('imapPassword')
  if (!cfg.smtp.host) missing.push('smtpHost')
  if (!cfg.smtp.password) missing.push('smtpPassword')
  if (missing.length) {
    throw new Error(`${PREFIX} missing configuration: ${missing.join(', ')}`)
  }
  try {
    safeAddress(cfg.address)
  } catch {
    throw new Error(`${PREFIX} address must be a single email address`)
  }
  if (!['tls', 'starttls', 'plain'].includes(cfg.imap.security)) {
    throw new Error(`${PREFIX} imapSecurity must be tls, starttls or plain`)
  }
  if (!['tls', 'starttls', 'plain'].includes(cfg.smtp.security)) {
    throw new Error(`${PREFIX} smtpSecurity must be tls, starttls or plain`)
  }
  if (!['securejoin', 'autocrypt'].includes(cfg.remote.mode)) {
    throw new Error(`${PREFIX} remoteMode must be securejoin or autocrypt`)
  }
  return cfg
}
