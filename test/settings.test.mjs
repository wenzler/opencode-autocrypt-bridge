import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { COMMAND_ALIASES, COMMAND_SPECS } from '../src/commands.js'
import { parseSessionCommand } from '../src/session.js'
import { parseInviteUrl, redactInviteUrl } from '../src/headers.js'
import { loadConfig } from '../src/config.js'
import { normalizeHost, positiveInteger } from '../src/values.js'
import { BridgeRpc } from '../src/rpc.js'
import {
  HOST_KEYS,
  SECRET_KEYS,
  SETTING_KEYS,
  SETTING_SPECS,
  SETTINGS_INPUT_PROPERTIES,
  SETTINGS_OUTPUT_PROPERTIES,
  UI_DEFAULTS,
  applySettingValues,
  settingsView,
} from '../src/settings.js'
import {
  mailTestCurrent,
  mailTestKey,
  secureJoinProgress,
  setupMarkdown,
  setupReadiness,
} from '../src/setup.js'

const FPR = '669AE77C1D829C65258FC4F8F220CFCAEAA9A4CE'
const INVITE = `OPENPGP4FPR:${FPR}#a=contact%40example.net&n=Contact&s=OLD_AUTH&i=42&v=3`

test('every advertised command alias is accepted by the parser', () => {
  for (const spec of COMMAND_SPECS) {
    for (const alias of spec.names.slice(1)) {
      assert.equal(COMMAND_ALIASES[alias], spec.names[0], `${alias} maps to ${spec.names[0]}`)
      assert.equal(parseSessionCommand(`!${alias} arg`).command, spec.names[0], `!${alias} parses`)
    }
  }
  assert.equal(parseSessionCommand('!output').command, 'peek')
})

function loadCommonJs(path, extraRequire = () => { throw new Error('unexpected require') }, globals = {}) {
  const source = readFileSync(fileURLToPath(new URL(path, import.meta.url)), 'utf8')
  const module = { exports: {} }
  const names = ['module', 'exports', 'require', ...Object.keys(globals)]
  const values = [module, module.exports, extraRequire, ...Object.values(globals)]
  new Function(...names, source)(...values)
  return module.exports
}

function loadGuiHelpers() {
  return loadCommonJs('../gui/helpers.js')
}

function collectStrings(value, out = new Set(), seen = new WeakSet()) {
  if (typeof value === 'string') {
    out.add(value)
    return out
  }
  if (!value || typeof value !== 'object' || seen.has(value)) return out
  seen.add(value)
  for (const [key, nested] of Object.entries(value)) {
    if (key === 'editor' || key === 'onChange' || key === 'onPress' || key === 'onSubmit') continue
    collectStrings(nested, out, seen)
  }
  return out
}

function findNode(node, predicate, seen = new WeakSet()) {
  if (!node || typeof node !== 'object' || seen.has(node)) return null
  seen.add(node)
  if (predicate(node)) return node
  for (const [key, nested] of Object.entries(node)) {
    if (key === 'editor' || key === 'onChange' || key === 'onPress' || key === 'onSubmit') continue
    if (nested && typeof nested === 'object') {
      const found = findNode(nested, predicate, seen)
      if (found) return found
    }
  }
  return null
}

async function renderSettingsGui(
  initialSettings,
  initialStatus,
  initialDebug = () => ({ enabled: false, entries: [], next: 0, selfTest: null }),
) {
  const helpers = loadGuiHelpers()
  const called = []
  const ui = {}
  for (const name of [
    'button', 'code', 'col', 'field', 'markdown', 'row', 'select',
    'settingsList', 'settingsRow', 'switch', 'text',
  ]) {
    ui[name] = (...args) => {
      if (name === 'settingsRow') return { kind: name, props: args[0], control: args[1] }
      if (name === 'settingsList') return { kind: name, props: args[0], children: args[1] }
      if (name === 'col' || name === 'row') return { kind: name, props: args[0], children: args[1] }
      return { kind: name, props: args[0] }
    }
  }
  const registrations = { pages: [], commands: [], slots: [] }
  let signalVersion = 0
  const editorSignal = (cb) => ({ Disconnect() {} })
  const plugin = {
    defineWindow: (setup) => {
      const ctx = {
        CreateSignal: () => ({
          Version: () => signalVersion,
          Fire: () => { signalVersion += 1 },
          Connect: editorSignal,
          Once: () => ({ Disconnect() {} }),
          Wait: () => new Promise(() => {}),
        }),
        CreateEditor: (initial = '') => {
          let text = String(initial)
          let version = 0
          return {
            Text: () => text,
            SetText: (next) => { text = String(next); version += 1 },
            Version: () => version,
            Focus() {}, Blur() {}, SelectAll() {},
            Focused: () => false,
            Selection: () => ({ start: 0, stop: 0 }),
            SetSelection() {}, Insert() {}, Undo() {}, Redo() {},
            Changed: { Connect: () => ({ Disconnect() {} }), Once: () => ({ Disconnect() {} }) },
            Submitted: { Connect: () => ({ Disconnect() {} }) },
            FocusChanged: { Connect: () => ({ Disconnect() {} }) },
            KeyPressed: { Connect: () => ({ Disconnect() {} }) },
          }
        },
        GetService: (name) => {
          if (name === 'Server') {
            return {
              IsLive: () => true,
              Connected: { Connect: () => ({ Disconnect() {} }) },
              RpcAsync: async (_rpcId, method, input) => {
                called.push({ method, input })
                if (method === 'getSettings') return { ok: true, json: { output: initialSettings() } }
                if (method === 'getStatus') return { ok: true, json: { output: initialStatus() } }
                if (method === 'getDebugLog') return { ok: true, json: { output: initialDebug(input) } }
                if (method === 'clearDebugLog') return { ok: true, json: { output: { accepted: true } } }
                if (method === 'runSelfTest') {
                  return {
                    ok: true,
                    json: {
                      output: {
                        started: true,
                        mode: input && input.mode ? input.mode : 'echo',
                        probeID: 'probe-123',
                        sessionID: input && input.sessionID ? input.sessionID : '',
                      },
                    },
                  }
                }
                if (method === 'listSessions') {
                  return {
                    ok: true,
                    json: {
                      output: {
                        sessions: [{
                          id: 'session-1', title: 'Phase A', projectID: 'project-1',
                          directory: '/work/alpha',
                        }],
                        projects: [{ id: 'project-1', directory: '/work/alpha' }],
                        boundSessionID: 'session-1',
                        emailDisabled: false,
                      },
                    },
                  }
                }
                return { ok: false, error: `unexpected RPC ${method}` }
              },
            }
          }
          if (name === 'Toast') return { Info() {}, Success() {}, Error() {} }
          if (name === 'Sessions') return { Routed: () => null }
          throw new Error(`unexpected service ${name}`)
        },
        AddSettingsPage: (spec) => { registrations.pages.push(spec); return { Withdraw() {}, Refresh() {} } },
        AddCommand: (spec) => { registrations.commands.push(spec); return { Withdraw() {}, Refresh() {} } },
        AddSlot: (spec) => { registrations.slots.push(spec); return { Withdraw() {}, Refresh() {} } },
      }
      setup(ctx)
      return { ctx }
    },
  }
  const task = {
    signal: new AbortController().signal,
    spawn(callback, ...args) {
      Promise.resolve().then(() => callback(...args)).catch(() => {})
      return { cancel() {} }
    },
    defer(callback, ...args) {
      Promise.resolve().then(() => callback(...args)).catch(() => {})
      return { cancel() {} }
    },
    delay() { return { cancel() {} } },
    wait() { return new Promise(() => {}) },
    cancel() {},
  }
  loadCommonJs('../gui/init.js', (id) => {
    if (id === '@opencode/plugin') return { defineWindow: plugin.defineWindow }
    if (id === '@opencode/ui') return ui
    if (id === './helpers.js') return helpers
    throw new Error(`unexpected GUI require ${id}`)
  }, { task })
  await new Promise((resolve) => setTimeout(resolve, 0))
  const page = registrations.pages[0]
  const view = {
    dark: false,
    reducedMotion: false,
    Memo: (_key, _version, build) => build(),
    Handler: (callback) => callback,
  }
  return { helpers, page, registrations, view, called }
}

test('one settings registry drives the RPC schema, stored values and GUI helpers', async () => {
  assert.deepEqual(Object.keys(SETTINGS_INPUT_PROPERTIES), SETTING_KEYS)
  assert.deepEqual(
    Object.keys(SETTINGS_OUTPUT_PROPERTIES),
    [...SETTING_KEYS, 'hasImapPassword', 'hasSmtpPassword', 'hasPinnedContactKey', 'hasSecureJoinAuth', 'hasPrivateKey', 'hasKeyPassphrase'],
  )
  const methods = BridgeRpc.methods
  assert.deepEqual(Object.keys(methods.updateSettings.input.properties), SETTING_KEYS)
  assert.equal(methods.getSettings.output.properties.hasSecureJoinAuth.type, 'boolean')
  assert.equal(methods.getStatus.output.properties.debugMode.type, 'boolean')
  assert.equal(methods.getDebugLog.output.properties.enabled.type, 'boolean')
  assert.deepEqual(methods.getDebugLog.input.properties.after, { type: 'number' })
  assert.ok(methods.clearDebugLog)
  assert.deepEqual(methods.runSelfTest.input.properties.mode.enum, ['echo', 'session'])
  assert.equal(SETTING_SPECS.debugMode.fallback, false)
  assert.equal(UI_DEFAULTS.debugMode, false)

  const helpers = loadGuiHelpers()
  assert.deepEqual(helpers.SETTING_KEYS, SETTING_KEYS)
  assert.deepEqual(helpers.SETTING_SPECS, SETTING_SPECS)
  assert.deepEqual(helpers.UI_DEFAULTS, UI_DEFAULTS)
  assert.deepEqual([...helpers.SECRET_KEYS].sort(), [...SECRET_KEYS].sort())
  assert.deepEqual([...helpers.HOST_KEYS].sort(), [...HOST_KEYS].sort())
  for (const value of [
    '', 'imap.example.org', 'https://imap.example.org/', 'user@imap.example.org/path?x=1',
    '  SSL://SMTP.Example.ORG/ignored  ', 'smtp.example.org#fragment',
  ]) {
    assert.equal(helpers.normalizeHost(value), normalizeHost(value))
  }
  for (const value of ['', '0', '-1', '2.9', 'abc', undefined, null, 25, 3600]) {
    assert.equal(helpers.positiveInteger(value, 30), positiveInteger(value, 30))
  }
  for (const value of [
    `OPENPGP4FPR:${FPR}#a=contact%40example.net&n=Contact+Name&s=OLD_AUTH&i=42&v=3`,
    `https://i.delta.chat/#${FPR}&v=3&a=me%40example.net&n=Bot&s=AUTH`,
    `OPENPGP4FPR:${FPR}#n=%E0%A4%A&s=%ZZ&i=%C3%A9`,
    `OPENPGP4FPR:${FPR}#n=%F0%9F%98%80&s=%ED%A0%80&i=%u1234&v=3&v=4`,
    `${FPR}&a=me%40example.net&s=AUTH&j=legacy`,
  ]) {
    assert.deepEqual(helpers.parseInviteUrl(value), parseInviteUrl(value), value)
  }
  const mailValues = {
    address: 'bot@example.org', imapHost: 'imap.example.org', imapPort: 993,
    imapSecurity: 'tls', imapUser: 'bot', imapPassword: '', imapMailbox: 'INBOX',
    smtpHost: 'smtp.example.org', smtpPort: 465, smtpSecurity: 'tls',
    smtpUser: 'bot', smtpPassword: '', verifyCertificate: true, pollIntervalMs: 30000,
  }
  const status = { configured: true, running: true }
  for (const values of [mailValues, { ...mailValues, imapPort: 143 }]) {
    for (const test of [null, { ok: false, key: 'x' }, { ok: true, key: helpers.mailTestKey(values) }]) {
      assert.equal(
        helpers.mailTestCurrent(values, status, test, helpers.mailTestKey(mailValues)),
        mailTestCurrent(values, status, test, mailTestKey(mailValues)),
      )
    }
  }
  const readinessInputs = [
    [{ address: 'bot@example.org', imapHost: 'imap.example.org', smtpHost: 'smtp.example.org', hasImapPassword: true, hasSmtpPassword: true, remoteMode: 'securejoin', pinnedContact: 'contact@example.net', pinnedFingerprint: FPR, hasSecureJoinAuth: true }, { configured: true, running: true, pinnedContact: 'contact@example.net', pinnedFingerprint: FPR, secureJoin: { hasAuth: true } }],
    [{ address: 'bot@example.org', imapHost: 'imap.example.org', smtpHost: 'smtp.example.org', hasImapPassword: true, hasSmtpPassword: true, remoteMode: 'autocrypt', pinnedContact: 'contact@example.net', pinnedFingerprint: FPR }, { configured: true, running: true, remoteMode: 'autocrypt', pinnedContact: 'contact@example.net', pinnedFingerprint: FPR, established: true, learnedFingerprint: FPR, secureJoin: {} }],
  ]
  for (const [values, current] of readinessInputs) {
    const extra = { mailTestAvailable: true, mailTestOk: true }
    assert.deepEqual(helpers.setupReadiness(values, current, extra), setupReadiness(values, current, extra))
    assert.deepEqual(helpers.secureJoinProgress(current), secureJoinProgress(current))
    assert.equal(helpers.setupMarkdown(helpers.setupReadiness(values, current, extra)), setupMarkdown(setupReadiness(values, current, extra)))
  }
})

test('Desktop loads the Psychoscript GUI folder from package metadata with required capabilities', () => {
  const pkg = JSON.parse(readFileSync(fileURLToPath(new URL('../package.json', import.meta.url)), 'utf8'))
  const manifest = readFileSync(fileURLToPath(new URL('../gui/plugin.toml', import.meta.url)), 'utf8')
  assert.match(manifest, /^id = "autocrypt-bridge"$/m)
  assert.match(manifest, /^entry = "init\.js"$/m)
  assert.match(manifest, /^contract = "1\.21"$/m)
  assert.match(manifest, /^capabilities = \["server-write"\]$/m)
  assert.match(manifest, new RegExp(`^version = "${pkg.version.replace(/\./g, '\\.')}"$`, 'm'))
  assert.equal(pkg.exports['./gui-experimental'], './gui/plugin.toml')
  assert.ok(pkg.files.includes('gui'))
  assert.equal(existsSync(fileURLToPath(new URL('../dist/gui-experimental.cjs', import.meta.url))), false)
  assert.equal(existsSync(fileURLToPath(new URL('../src/gui.tsx', import.meta.url))), false)
  const init = readFileSync(fileURLToPath(new URL('../gui/init.js', import.meta.url)), 'utf8')
  assert.match(init, /require\('\.\/helpers\.js'\)/)
  assert.match(init, /SETTING_SPECS,\s*SETTING_KEYS,[\s\S]*UI_DEFAULTS/)
  assert.match(init, /module\.exports = plugin\.defineWindow\(/)
  assert.doesNotMatch(init, /defineApp|Runtime\.|Ipc\./)
})

test('the GUI hides every SecureJoin-only control outside SecureJoin mode', async () => {
  const FPR = '669AE77C1D829C65258FC4F8F220CFCAEAA9A4CE'
  const helpers = loadGuiHelpers()
  const makeSettings = (overrides = {}) => ({
    ...helpers.UI_DEFAULTS,
    address: 'bot@example.org',
    imapHost: 'imap.example.org',
    smtpHost: 'smtp.example.org',
    pinnedContact: 'contact@example.net',
    pinnedFingerprint: FPR,
    hasImapPassword: true,
    hasSmtpPassword: true,
    hasSecureJoinAuth: true,
    ...overrides,
  })
  const makeStatus = (overrides = {}) => ({
    configured: true,
    running: true,
    remoteMode: 'securejoin',
    address: 'bot@example.org',
    pinnedContact: 'contact@example.net',
    pinnedFingerprint: FPR,
    learnedFingerprint: '',
    established: false,
    verified: false,
    handshake: 'idle',
    secureJoin: {
      status: 'auth-sent', address: 'contact@example.net', fingerprint: FPR,
      hasAuth: true, version: '3',
    },
    sessionID: 'session-1',
    sessionTitle: 'Phase A',
    sessionDirectory: '/work/alpha',
    queuedReplies: 0,
    quarantinedInbound: 0,
    openQuestions: 0,
    stalledAnswers: 0,
    lastQuestionWarning: '',
    lastPushMessage: 'UID 1 · handled · contact@example.net · hello',
    lastManualFetchMessage: 'UID 0 · handled',
    lastResponsePreview: 'A reply preview',
    ...overrides,
  })
  const secureJoinStatus = makeStatus()
  const rendered = await renderSettingsGui(() => makeSettings(), () => secureJoinStatus)
  assert.equal(rendered.registrations.pages.length, 1)
  assert.equal(rendered.registrations.pages[0].id, 'autocrypt-bridge')
  assert.equal(rendered.registrations.commands.length, 2)
  assert.equal(rendered.registrations.commands[0].section, 'session')
  assert.equal(rendered.registrations.slots[0].at, 'session.location.menu')
  const actionStrings = [...collectStrings(rendered.page.renderActions(rendered.view))]
  assert.ok(actionStrings.some((text) => text.includes('Refresh')))
  const secureJoinTree = rendered.page.render(rendered.view)
  const secureJoinStrings = [...collectStrings(secureJoinTree)]
  for (const marker of [
    'Contact invite URL / invite fields',
    'Fill SecureJoin fields',
    'SecureJoin connection',
    'SecureJoin setup',
    'Start SecureJoin',
    'SecureJoin auth code (s=)',
    'Invite display name (n=)',
    'SecureJoin version (v=)',
    'Relay addresses (r=)',
    'Legacy invite number (i=/j=)',
    'SecureJoin verified:',
  ]) {
    assert.ok(secureJoinStrings.some((text) => text.includes(marker)), `${marker} is shown in SecureJoin mode`)
  }
  assert.ok(secureJoinStrings.some((text) => text.includes('Last push message: UID 1 · handled · contact@example.net · hello')))
  assert.ok(secureJoinStrings.some((text) => text.includes('Last manual interval fetch message: UID 0 · handled')))
  assert.ok(secureJoinStrings.some((text) => text.includes('Last response: A reply preview')))

  const modeSelect = findNode(secureJoinTree, (node) => node.kind === 'select' && node.props && node.props.label === 'Remote type')
  assert.ok(modeSelect, 'remote type selector is rendered')
  modeSelect.props.onChange({ value: 'autocrypt' })
  // The status response updates only on the next poll; the selected mode must
  // already hide SecureJoin-only guidance and controls in the rendered form.
  const autocryptTree = rendered.page.render(rendered.view)
  const autocryptStrings = [...collectStrings(autocryptTree)]
  for (const marker of [
    'Contact invite URL / invite fields',
    'Fill SecureJoin fields',
    'SecureJoin connection',
    'SecureJoin setup',
    'Start SecureJoin',
    'SecureJoin auth code (s=)',
    'Invite display name (n=)',
    'SecureJoin version (v=)',
    'Relay addresses (r=)',
    'Legacy invite number (i=/j=)',
    'SecureJoin verified:',
  ]) {
    assert.ok(!autocryptStrings.some((text) => text.includes(marker)), `${marker} is hidden in Autocrypt mode`)
  }
  assert.ok(autocryptStrings.some((text) => text.includes('Send Autocrypt request')))
  assert.ok(autocryptStrings.some((text) => text.includes('Autocrypt setup')))
})

test('the mail and attachment size limits survive config reuse', () => {
  const cfg = loadConfig({
    address: 'bot@example.org', imapHost: 'imap.example.org', imapPassword: 'p',
    smtpHost: 'smtp.example.org', smtpPassword: 'p', pinnedContact: 'contact@example.net',
    pinnedFingerprint: FPR,
  }, { AC_MAX_MESSAGE_BYTES: '12345', AC_MAX_ATTACHMENT_BYTES: '2345' })
  assert.equal(cfg.maxMessageBytes, 12345)
  assert.equal(cfg.maxAttachmentBytes, 2345)
})

test('a redacted invite URL keeps the stored secret; a new secret URL replaces it', () => {
  const stored = { inviteUrl: INVITE }
  const redacted = redactInviteUrl(INVITE)
  assert.doesNotMatch(redacted, /OLD_AUTH|OLD_AUTH|i=42/)
  assert.deepEqual(applySettingValues(stored, { inviteUrl: redacted }), stored)
  const updated = applySettingValues(stored, { inviteUrl: INVITE.replace('OLD_AUTH', 'NEW_AUTH') })
  assert.match(updated.inviteUrl, /NEW_AUTH/)
  assert.doesNotMatch(updated.inviteUrl, /OLD_AUTH/)
  const view = settingsView(stored)
  assert.equal(view.hasSecureJoinAuth, true)
  assert.equal(view.inviteUrl, redacted)
  assert.equal(view.imapPassword, '')
})

test('percent-encoded invite secrets are redacted and preserved like literal ones', () => {
  const stored = { inviteUrl: `OPENPGP4FPR:${FPR}#a=contact%40example.net&v=3&%73=OLD_AUTH&%69=42` }
  const redacted = redactInviteUrl(stored.inviteUrl)
  assert.doesNotMatch(redacted, /OLD_AUTH|42/)
  assert.deepEqual(applySettingValues(stored, { inviteUrl: redacted }), stored)
  const updated = applySettingValues(stored, {
    inviteUrl: stored.inviteUrl.replace('OLD_AUTH', 'NEW_AUTH'),
  })
  assert.match(updated.inviteUrl, /NEW_AUTH/)
  assert.doesNotMatch(updated.inviteUrl, /OLD_AUTH/)
  const view = settingsView(stored)
  assert.equal(view.hasSecureJoinAuth, true)
  assert.equal(view.inviteUrl, redacted)
})

test('Autocrypt key confirmation does not claim SecureJoin verification', () => {
  const values = {
    address: 'bot@example.org', imapHost: 'imap.example.org', smtpHost: 'smtp.example.org',
    hasImapPassword: true, hasSmtpPassword: true, pinnedContact: 'contact@example.net',
    pinnedFingerprint: FPR,
  }
  const result = {
    configured: true, running: true, remoteMode: 'autocrypt', pinnedContact: 'contact@example.net',
    pinnedFingerprint: FPR, established: true, verified: false, learnedFingerprint: FPR,
  }
  const autocrypt = setupReadiness(values, result, {})
  assert.equal(autocrypt.established, true)
  assert.equal(autocrypt.learned, true)
  assert.equal(autocrypt.secureJoinVerified, false)
  assert.equal(autocrypt.verified, true)
  assert.equal(autocrypt.next.id, 'done')
  const securejoin = setupReadiness(
    { ...values, remoteMode: 'securejoin', secureJoinAuth: 'AUTH' },
    { ...result, remoteMode: 'securejoin', secureJoin: { hasAuth: true } },
    {},
  )
  assert.equal(securejoin.verified, false)
  assert.equal(securejoin.next.id, 'verify')
})

test('the GUI shows the live debug trace, self-test controls and debug status when enabled', async () => {
  const helpers = loadGuiHelpers()
  const settings = {
    ...helpers.UI_DEFAULTS,
    address: 'bot@example.org',
    imapHost: 'imap.example.org',
    smtpHost: 'smtp.example.org',
    pinnedContact: 'contact@example.net',
    pinnedFingerprint: FPR,
    hasImapPassword: true,
    hasSmtpPassword: true,
    remoteMode: 'autocrypt',
    debugMode: true,
  }
  const status = {
    configured: true,
    running: true,
    remoteMode: 'autocrypt',
    address: 'bot@example.org',
    pinnedContact: 'contact@example.net',
    pinnedFingerprint: FPR,
    learnedFingerprint: FPR,
    established: true,
    verified: false,
    secureJoin: {},
    sessionID: 'session-1',
    sessionTitle: 'Phase A',
    sessionDirectory: '/work/alpha',
    queuedReplies: 0,
    quarantinedInbound: 0,
    openQuestions: 0,
    stalledAnswers: 0,
    lastQuestionWarning: '',
    lastPushMessage: '',
    lastManualFetchMessage: '',
    lastResponsePreview: '',
    debugMode: true,
  }
  const debugLog = () => ({
    enabled: true,
    entries: [{
      seq: 3,
      at: '2026-12-26T10:11:12.000Z',
      area: 'inbound',
      event: 'received',
      detail: 'summary="debug ping"',
    }],
    next: 3,
    selfTest: {
      id: 'probe-123',
      mode: 'echo',
      state: 'complete',
      sessionID: '',
      startedAt: 1000,
      updatedAt: 2000,
      roundTripMs: 123,
      outputs: 1,
      lastError: '',
    },
  })
  const rendered = await renderSettingsGui(() => settings, () => status, debugLog)
  await new Promise((resolve) => setTimeout(resolve, 20))
  const tree = rendered.page.render(rendered.view)
  const strings = [...collectStrings(tree)]
  for (const marker of [
    'Debug mode: on',
    'Self-test: complete (echo)',
    'Debug mode (local trace)',
    'Echo self-test',
    'Session self-test',
    'Clear trace log',
    'inbound/received',
    'summary="debug ping"',
  ]) {
    assert.ok(strings.some((text) => text.includes(marker)), `${marker} is shown in debug mode`)
  }
  assert.ok(rendered.called.some((entry) => entry.method === 'getDebugLog'))

  const echoButton = findNode(tree, (node) => node.kind === 'button' && node.props && node.props.text === 'Echo self-test')
  assert.ok(echoButton)
  assert.equal(echoButton.props.disabled, false)
  echoButton.props.onPress()
  await new Promise((resolve) => setTimeout(resolve, 20))
  assert.ok(rendered.called.some((entry) => entry.method === 'runSelfTest' && entry.input && entry.input.mode === 'echo'))

  const clearButton = findNode(rendered.page.render(rendered.view), (node) => (
    node.kind === 'button' && node.props && node.props.text === 'Clear trace log'
  ))
  assert.ok(clearButton)
  assert.equal(clearButton.props.disabled, false)
  clearButton.props.onPress()
  await new Promise((resolve) => setTimeout(resolve, 20))
  assert.ok(rendered.called.some((entry) => entry.method === 'clearDebugLog'))

  const offRendered = await renderSettingsGui(
    () => ({ ...settings, debugMode: false }),
    () => ({ ...status, debugMode: false, established: false, learnedFingerprint: '', secureJoin: {} }),
  )
  const offStrings = [...collectStrings(offRendered.page.render(offRendered.view))]
  assert.ok(offStrings.some((text) => text.includes('Debug mode: off')))
  assert.ok(offStrings.some((text) => text.includes('No trace is captured while Debug mode is off.')))
})
