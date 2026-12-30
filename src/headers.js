function foldKeydata(prefix, publicB64, lineWidth = 76) {
  const chunks = String(publicB64).match(new RegExp(`.{1,${lineWidth}}`, 'g')) || []
  return `${prefix}${chunks.join('\r\n ')}`
}

/** Accept only a single, plain addr-spec for header construction. */
export function safeAddress(value) {
  const address = String(value ?? '').trim().toLowerCase()
  if (!/^[^<>\s@]+@[^<>\s@]+$/.test(address)) {
    throw new Error(`Invalid email address for Autocrypt header: ${JSON.stringify(address)}`)
  }
  return address
}

/** Build an Autocrypt header value. keydata must be the last attribute. */
export function autocryptHeader(address, publicB64, preferEncryptMutual, lineWidth = 78) {
  const prefix = `addr=${safeAddress(address)}; ${preferEncryptMutual ? 'prefer-encrypt=mutual; ' : ''}keydata=`
  return foldKeydata(prefix, publicB64, lineWidth)
}

/** Build an Autocrypt-Gossip header value (no prefer-encrypt attribute). */
export function autocryptGossipHeader(address, publicB64, lineWidth = 78) {
  return foldKeydata(`addr=${safeAddress(address)}; keydata=`, publicB64, lineWidth)
}

/** Unfold a header value that was continued on lines starting with whitespace. */
export function unfold(value) {
  return String(value || '').replace(/\r?\n[ \t]+/g, '')
}

export function normalizeBase64(value) {
  return String(value || '').replace(/\s+/g, '')
}

/**
 * Normalize an OpenPGP fingerprint. Accepts bare hex, grouped hex,
 * `OPENPGP4FPR:` URIs, and contact-invite URIs whose fragment starts with the
 * fingerprint. Only the fingerprint is used; all other URI parameters are
 * ignored by this function.
 */
export function normalizeFingerprint(value) {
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

/**
 * Parse a SecureJoin contact invite URI locally.
 *
 * The bridge joins an invite supplied by the pinned contact; it never creates
 * one. URIs such as `OPENPGP4FPR:FPR#a=...&n=...&s=AUTH&v=3` and
 * `https://example.org/#FPR&...&s=AUTH` are accepted from any issuer. The auth
 * code is used only for the IMAP/SMTP handshake; no URL is fetched.
 */
export function parseInviteUrl(value) {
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
  const params = new URLSearchParams(pairs.join('&'))
  return {
    fingerprint,
    address: String(params.get('a') || '').toLowerCase(),
    name: String(params.get('n') || ''),
    version: String(params.get('v') || ''),
    auth: String(params.get('s') || ''),
    inviteNumber: String(params.get('i') || params.get('j') || ''),
    relays: String(params.get('r') || ''),
    groupID: String(params.get('x') || ''),
    groupName: String(params.get('g') || ''),
    broadcastName: String(params.get('b') || ''),
  }
}

const INVITE_SECRET_NAMES = new Set(['s', 'i', 'j'])

/**
 * True for an invite query pair whose decoded name is s=, i= or j=.
 *
 * `URLSearchParams` decodes parameter names in parseInviteUrl(), so redaction
 * and secret detection must decode them the same way. Otherwise `%73=SECRET`
 * is accepted as an auth code but displayed verbatim.
 */
export function isInviteSecretPair(pair) {
  const name = String(pair || '').split('=', 1)[0]
  const decoded = new URLSearchParams(`${name}=`).keys().next().value ?? name
  return INVITE_SECRET_NAMES.has(String(decoded).split('=')[0].toLowerCase())
}

/**
 * Hide SecureJoin secrets when displaying an invite URL in the GUI.
 *
 * The full URL is kept in local settings because `s=` is the auth code the
 * bridge uses to join. This redacted copy is only for display and RPC reads.
 */
export function redactInviteUrl(value) {
  const text = String(value || '').trim().replace(/%23/gi, '#')
  if (!text) return ''
  const withoutSecretPairs = (part) => part
    .split('&')
    .filter((pair) => !isInviteSecretPair(pair))
    .join('&')

  // In OPENPGP4FPR form the fingerprint is before the hash, so every pair
  // after it is a real query pair and must be filtered. In ordinary URLs the
  // first token after the hash is the fingerprint.
  const openpgp = /^(OPENPGP4FPR:\s*[^#&]+)#([\s\S]*)$/i.exec(text)
  if (openpgp) {
    const kept = withoutSecretPairs(openpgp[2])
    return `${openpgp[1]}#${kept}`
  }
  const hash = text.indexOf('#')
  if (hash >= 0) {
    const prefix = text.slice(0, hash + 1)
    const [fingerprint, ...pairs] = text.slice(hash + 1).split('&')
    const kept = withoutSecretPairs(pairs.join('&'))
    return `${prefix}${fingerprint}${kept ? `&${kept}` : ''}`
  }
  const [first, ...pairs] = text.split('&')
  const kept = withoutSecretPairs(pairs.join('&'))
  return `${first}${kept ? `&${kept}` : ''}`
}

/** Remove armor framing and return the binary Transferable Public Key as base64. */
export function armorToBase64(armored) {
  const lines = String(armored).split(/\r?\n/)
  const start = lines.findIndex((line) => line.startsWith('-----BEGIN PGP PUBLIC KEY BLOCK-----'))
  const end = lines.findIndex((line, index) => index > start && line.startsWith('-----END PGP PUBLIC KEY BLOCK-----'))
  if (start < 0 || end <= start) throw new Error('Invalid armored public key')
  const data = lines
    .slice(start + 1, end)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith('=') && !line.includes(':') && /^[A-Za-z0-9+/]+={0,2}$/.test(line))
    .join('')
  if (!data) throw new Error('Empty armored public key')
  return data
}

/** Convert an armored public key, or already-base64 keydata, to Autocrypt keydata. */
export function publicKeyToBase64(value) {
  const text = String(value || '').trim()
  if (!text) return ''
  if (!text.includes('-----BEGIN PGP PUBLIC KEY BLOCK-----')) return normalizeBase64(text)
  return armorToBase64(text)
}

/** Parse an Autocrypt header and return { addr, keydata, preferEncrypt }. */
function parseAutocryptValue(rawValue) {
  const value = unfold(rawValue)
  const attributes = new Map()
  for (const part of value.split(';')) {
    const trimmed = part.trim()
    if (!trimmed) continue
    const index = trimmed.indexOf('=')
    if (index < 0) return undefined
    const key = trimmed.slice(0, index).trim().toLowerCase()
    const val = trimmed.slice(index + 1).trim().replace(/^"(.*)"$/, '$1')
    // Autocrypt allows extension attributes prefixed with `_`; any other
    // unknown attribute makes the header invalid instead of silently ignored.
    if (!key || (!['addr', 'prefer-encrypt', 'keydata'].includes(key) && !key.startsWith('_'))) {
      return undefined
    }
    attributes.set(key, val)
  }
  const addr = String(attributes.get('addr') || '').trim().toLowerCase()
  const keydata = normalizeBase64(attributes.get('keydata'))
  if (!addr || !keydata || !/^[A-Za-z0-9+/]+={0,2}$/.test(keydata)) return undefined
  const preference = String(attributes.get('prefer-encrypt') || '').trim().toLowerCase()
  if (preference && preference !== 'mutual' && preference !== 'nopreference') return undefined
  return { addr, keydata, preferEncrypt: preference === 'mutual' }
}

export function parseAutocryptHeader(rawValue, from) {
  const parsed = parseAutocryptValue(rawValue)
  if (!parsed) return undefined
  if (parsed.addr !== String(from || '').trim().toLowerCase()) return undefined
  return parsed
}

/** Use the last valid Autocrypt header from a message's repeated headers. */
export function parseAutocryptHeaders(values, from) {
  let result
  for (const value of values || []) {
    const parsed = parseAutocryptHeader(value, from)
    if (parsed) result = parsed
  }
  return result
}

/** Parse Autocrypt-Gossip values by each header's own addr; last valid wins. */
export function parseAutocryptGossipHeaders(values) {
  const byAddress = new Map()
  for (const value of values || []) {
    const parsed = parseAutocryptValue(value)
    // Gossip has no preference attribute; ignore one if present rather than
    // letting it alter encryption policy.
    if (!parsed || parsed.preferEncrypt) continue
    byAddress.set(parsed.addr, { ...parsed, preferEncrypt: false })
  }
  return [...byAddress.values()]
}
