import assert from 'node:assert/strict'
import { simpleParser } from 'mailparser'
import { decryptMessage } from '../src/crypto.js'
import { extractArmored, parseRawHeaders } from '../src/mime.js'

function rawOf(entry) {
  return typeof entry === 'string' ? entry : String(entry?.raw || '')
}

/** Decrypt a PGP/MIME test mail and require a valid signature. */
export async function decryptRaw(entry, identity) {
  const raw = rawOf(entry)
  const armored = extractArmored(raw)
  assert.ok(armored, 'mail is PGP/MIME encrypted')
  const result = await decryptMessage(armored, identity, identity.publicB64)
  assert.equal(result.signatureVerified, true)
  return result.data
}

export async function decryptText(entry, identity) {
  const parsed = await simpleParser(await decryptRaw(entry, identity), {
    skipHtmlToText: true,
    skipTextToHtml: true,
  })
  return String(parsed.text || '')
}

export async function decryptedRaw(entry, identity) {
  return (await decryptRaw(entry, identity)).toString('utf8')
}

export async function innerHeaders(entry, identity) {
  return parseRawHeaders(await decryptRaw(entry, identity))
}

export async function allInnerHeaders(entries, identity) {
  const result = []
  for (const entry of entries) result.push(await innerHeaders(entry, identity))
  return result
}

export async function decryptedEntries(entries, identity) {
  const result = []
  for (const entry of entries) {
    result.push({ entry, raw: await decryptedRaw(entry, identity) })
  }
  return result
}
