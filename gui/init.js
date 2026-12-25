'use strict'

const pluginModule = require('@opencode/plugin')
const plugin = pluginModule.default || pluginModule
const uiModule = require('@opencode/ui')
const ui = uiModule.default || uiModule
const {
  SETTING_SPECS,
  SETTING_KEYS,
  SECRET_KEYS,
  HOST_KEYS,
  UI_DEFAULTS,
  normalizeHost,
  positiveInteger,
  parseInviteUrl,
  mailTestKey,
  mailTestCurrent,
  setupReadiness,
  secureJoinProgress,
  setupMarkdown,
} = require('./helpers.js')

const RPC_ID = 'autocrypt-bridge'
const SELECT_KEYS = new Set(['imapSecurity', 'smtpSecurity', 'remoteMode'])
const BOOLEAN_KEYS = new Set(
  Object.entries(SETTING_SPECS).filter(([, spec]) => spec.type === 'boolean').map(([key]) => key),
)
const EDITOR_KEYS = SETTING_KEYS.filter((key) => !SELECT_KEYS.has(key) && !BOOLEAN_KEYS.has(key))
const SECURITY_OPTIONS = [
  { value: 'tls', label: 'TLS' },
  { value: 'starttls', label: 'STARTTLS' },
  { value: 'plain', label: 'Plain' },
]
const FIELD_WIDTH = 250
const ROW_GAP = 8

module.exports = plugin.defineWindow((ctx) => {
  const Server = ctx.GetService('Server')
  const Toast = ctx.GetService('Toast')
  const Sessions = ctx.GetService('Sessions')

  const changed = ctx.CreateSignal()
  const editors = {}
  for (const key of EDITOR_KEYS) editors[key] = ctx.CreateEditor('')

  const state = {
    loaded: false,
    settings: {},
    status: null,
    sessions: null,
    busy: false,
    message: '',
    mailTest: null,
    appliedMailKey: '',
    selectedSessionID: '',
    form: {},
  }

  for (const editor of Object.values(editors)) {
    editor.Changed.Connect(() => changed.Fire())
  }

  function errorText(error) {
    return error && error.message ? error.message : String(error)
  }

  async function rpc(method, input = {}) {
    if (!Server.IsLive()) throw new Error('OpenCode server is not connected')
    const response = await Server.RpcAsync(RPC_ID, method, input)
    if (!response.ok) throw new Error(response.text || response.error || `RPC ${method} failed`)
    let body = response.json
    if (body === undefined || body === null) {
      const text = String(response.text || '').trim()
      if (!text) return undefined
      try { body = JSON.parse(text) } catch { return text }
    }
    if (body && typeof body === 'object' && Object.prototype.hasOwnProperty.call(body, 'output')) {
      return body.output
    }
    return body
  }

  function mode() {
    const selected = state.form.remoteMode
    return String(selected || state.settings.remoteMode || 'securejoin') === 'autocrypt'
      ? 'autocrypt'
      : 'securejoin'
  }

  function formValue(key) {
    const selected = state.form[key]
    if (selected !== undefined) return String(selected)
    const saved = state.settings[key]
    if (saved !== undefined && saved !== null && saved !== '') return String(saved)
    return String(UI_DEFAULTS[key] ?? '')
  }

  function checked(key) {
    const selected = state.form[key]
    if (selected !== undefined) return Boolean(selected)
    const saved = state.settings[key]
    if (saved !== undefined && saved !== null && saved !== '') return Boolean(saved)
    return Boolean(UI_DEFAULTS[key])
  }

  function populateForm(settings) {
    const view = settings || {}
    for (const key of EDITOR_KEYS) {
      if (SECRET_KEYS.has(key)) {
        editors[key].SetText('')
        continue
      }
      let value = view[key]
      if (value === undefined || value === null) value = UI_DEFAULTS[key] ?? ''
      editors[key].SetText(String(value))
    }
    const nextForm = {}
    for (const key of SELECT_KEYS) {
      const value = view[key]
      nextForm[key] = value !== undefined && value !== null && value !== ''
        ? String(value)
        : String(UI_DEFAULTS[key] ?? '')
    }
    for (const key of BOOLEAN_KEYS) {
      const value = view[key]
      nextForm[key] = value !== undefined && value !== null && value !== ''
        ? Boolean(value)
        : Boolean(UI_DEFAULTS[key])
    }
    state.form = nextForm
  }

  function collectPayload() {
    const payload = {}
    for (const key of SETTING_KEYS) {
      const spec = SETTING_SPECS[key]
      if (BOOLEAN_KEYS.has(key)) {
        payload[key] = checked(key)
      } else if (SELECT_KEYS.has(key)) {
        payload[key] = formValue(key)
      } else if (spec.type === 'number') {
        payload[key] = positiveInteger(editors[key].Text(), spec.fallback)
      } else if (HOST_KEYS.has(key)) {
        payload[key] = normalizeHost(editors[key].Text())
      } else {
        const text = editors[key].Text()
        payload[key] = text || (UI_DEFAULTS[key] ?? '')
      }
    }
    return payload
  }

  function currentSettingsView() {
    const payload = collectPayload()
    return {
      ...state.settings,
      ...payload,
      hasImapPassword: Boolean(state.settings.hasImapPassword || payload.imapPassword),
      hasSmtpPassword: Boolean(state.settings.hasSmtpPassword || payload.smtpPassword),
      hasPinnedContactKey: Boolean(state.settings.hasPinnedContactKey || payload.pinnedContactKey),
      hasSecureJoinAuth: Boolean(state.settings.hasSecureJoinAuth || payload.secureJoinAuth),
      hasPrivateKey: Boolean(state.settings.hasPrivateKey || payload.privateKeyArmored),
      hasKeyPassphrase: Boolean(state.settings.hasKeyPassphrase || payload.keyPassphrase),
    }
  }

  function currentReadiness() {
    return setupReadiness(currentSettingsView(), state.status, {
      mailTestAvailable: true,
      mailTestOk: mailTestCurrent(
        collectPayload(),
        state.status,
        state.mailTest,
        state.appliedMailKey,
      ),
    })
  }

  function joinedProgress() {
    return secureJoinProgress(state.status || {})
  }

  function applySessions(nextSessions) {
    const previous = state.sessions
    const previousBound = previous
      ? (previous.emailDisabled ? 'none' : (previous.boundSessionID || ''))
      : null
    const nextBound = nextSessions
      ? (nextSessions.emailDisabled ? 'none' : (nextSessions.boundSessionID || ''))
      : ''
    state.sessions = nextSessions || null
    if (!state.selectedSessionID || (previousBound !== null && state.selectedSessionID === previousBound)) {
      state.selectedSessionID = nextBound
    }
  }

  async function reloadAll({ populate = true } = {}) {
    const [settings, status, sessions] = await Promise.all([
      rpc('getSettings'),
      rpc('getStatus'),
      rpc('listSessions'),
    ])
    state.settings = settings || {}
    if (populate) {
      populateForm(state.settings)
      state.appliedMailKey = mailTestKey(state.settings)
    }
    state.status = status || null
    applySessions(sessions)
    state.loaded = true
    changed.Fire()
  }

  async function loadInitial() {
    try {
      await reloadAll({ populate: true })
      state.message = ''
    } catch (error) {
      state.message = `Could not load settings: ${errorText(error)}`
    } finally {
      changed.Fire()
    }
  }

  async function refreshManual() {
    if (state.busy) return
    state.busy = true
    state.message = ''
    changed.Fire()
    try {
      await reloadAll({ populate: true })
    } catch (error) {
      state.message = `Could not load settings: ${errorText(error)}`
    } finally {
      state.busy = false
      changed.Fire()
    }
  }

  async function pollBackground() {
    try {
      const [status, sessions] = await Promise.all([
        rpc('getStatus'),
        rpc('listSessions'),
      ])
      let dirty = false
      if (status && JSON.stringify(status) !== JSON.stringify(state.status)) {
        state.status = status
        dirty = true
      }
      if (sessions) {
        const previousSessions = JSON.stringify(state.sessions)
        const previousSelected = state.selectedSessionID
        applySessions(sessions)
        if (JSON.stringify(sessions) !== previousSessions || state.selectedSessionID !== previousSelected) {
          dirty = true
        }
      }
      if (dirty) changed.Fire()
    } catch {
      // Keep the last good view; manual Refresh reports connection problems.
    }
  }

  async function testMail() {
    if (state.busy) return
    const key = mailTestKey(collectPayload())
    state.busy = true
    state.message = ''
    changed.Fire()
    try {
      const result = await rpc('testMailAccount', collectPayload())
      const ok = Boolean(result && result.imap && result.smtp)
      state.mailTest = { ...(result || {}), ok, key }
      const detail = result && result.errors && result.errors.length
        ? ` — ${result.errors.join('; ')}`
        : ''
      state.message = `${ok ? 'IMAP and SMTP login succeeded' : 'Mail account check failed'}${detail}`
      if (ok) Toast.Success('Mail account OK', detail ? result.errors.join('; ') : undefined)
      else Toast.Error('Mail account problem', detail ? result.errors.join('; ') : undefined)
    } catch (error) {
      const text = errorText(error)
      state.mailTest = { ok: false, errors: [text], key }
      state.message = text
      Toast.Error('Mail account check failed', text)
    } finally {
      state.busy = false
      changed.Fire()
    }
  }

  async function runAction(label, action) {
    if (state.busy) return
    state.busy = true
    state.message = ''
    changed.Fire()
    try {
      const next = await action()
      if (next && typeof next === 'object') state.status = next
      await reloadAll({ populate: true })
      Toast.Success(label)
    } catch (error) {
      const text = errorText(error)
      state.message = text
      Toast.Error(label, text)
    } finally {
      state.busy = false
      changed.Fire()
    }
  }

  const save = () => runAction('Settings saved', () => rpc('updateSettings', collectPayload()))
  const cancelJoin = () => runAction('SecureJoin cancelled', () => rpc('cancelSecureJoin'))
  const startJoin = () => runAction('SecureJoin started', () => rpc('startSecureJoin'))
  const startHandshake = () => runAction('Autocrypt request sent', () => rpc('startHandshake'))
  const rescanInbox = () => runAction('Inbox rescanned', () => rpc('rescanInbox'))
  const resetContact = () => runAction('Contact reset', () => rpc('resetContact'))
  const bindSession = () => runAction('Session switched', () => rpc('bindSession', {
    sessionID: String(state.selectedSessionID || '').trim(),
  }))

  async function bindCurrentSession(sessionID) {
    try {
      const next = await rpc('bindSession', { sessionID })
      if (next && typeof next === 'object') state.status = next
      const status = await rpc('getStatus')
      if (status) state.status = status
      const sessions = await rpc('listSessions')
      if (sessions) applySessions(sessions)
      Toast.Success('Email bridge session switched', `A new email thread announces session ${sessionID}.`)
      changed.Fire()
    } catch (error) {
      Toast.Error('Email bridge binding failed', errorText(error))
    }
  }

  async function disableEmailBridge() {
    try {
      const next = await rpc('bindSession', { sessionID: 'none' })
      if (next && typeof next === 'object') state.status = next
      const status = await rpc('getStatus')
      if (status) state.status = status
      const sessions = await rpc('listSessions')
      if (sessions) applySessions(sessions)
      Toast.Success('Email bridge disabled', 'No session is bound. Bind one here or reply !use <session> by email.')
      changed.Fire()
    } catch (error) {
      Toast.Error('Email bridge binding failed', errorText(error))
    }
  }

  async function fillFromInvite() {
    if (state.busy) return
    state.busy = true
    state.message = ''
    changed.Fire()
    try {
      const parsed = parseInviteUrl(editors.inviteUrl.Text())
      if (!parsed) throw new Error('Empty invite URL')
      if (!parsed.fingerprint) throw new Error('Invite contains no OpenPGP fingerprint')
      editors.pinnedFingerprint.SetText(parsed.fingerprint)
      if (parsed.address) editors.pinnedContact.SetText(parsed.address)
      editors.secureJoinAuth.SetText(parsed.auth)
      editors.secureJoinName.SetText(parsed.name)
      editors.secureJoinVersion.SetText(parsed.version || '3')
      editors.secureJoinRelays.SetText(parsed.relays)
      editors.secureJoinInviteNumber.SetText(parsed.inviteNumber)
      if (!parsed.auth) {
        state.message = 'Invite has no s= auth code; enter it manually below before starting SecureJoin.'
      }
      const details = [parsed.fingerprint, parsed.address, parsed.name].filter(Boolean).join(' · ')
      Toast.Success('Invite fields filled', details)
    } catch (error) {
      const text = errorText(error)
      state.message = text
      Toast.Error('Invite fields filled', text)
    } finally {
      state.busy = false
      changed.Fire()
    }
  }

  function sessionText() {
    const catalog = state.sessions
    if (!catalog) return 'Loading…'
    if (!catalog.sessions || !catalog.sessions.length) return 'No open sessions found.'
    const bound = (catalog.sessions || []).find((entry) => entry.id === catalog.boundSessionID)
    const boundLabel = catalog.emailDisabled
      ? 'DISABLED — no session bound'
      : bound
        ? `${bound.title} — ${bound.directory || bound.id}`
        : (catalog.boundSessionID || '(none)')
    const lines = [
      `Email session: ${boundLabel}`,
      `Projects: ${catalog.projects ? catalog.projects.length : 0} · Sessions: ${catalog.sessions.length}`,
      '',
    ]
    for (const project of (catalog.projects || []).slice(0, 8)) {
      lines.push(`${project.directory || project.id || '(unknown directory)'} [${project.id || 'unknown'}]`)
      const inProject = catalog.sessions
        .filter((entry) => entry.projectID === project.id && entry.directory === project.directory)
        .slice(0, 12)
      for (const entry of inProject) {
        const marker = entry.id === catalog.boundSessionID ? '  [bound]' : ''
        lines.push(`  ${entry.title} — ${entry.id}${marker}`)
      }
    }
    return lines.join('\n')
  }

  function sessionOptions() {
    const catalog = state.sessions
    const options = [{ value: 'none', label: 'None — disable email bridge' }]
    for (const entry of (catalog && catalog.sessions) || []) {
      options.push({
        value: entry.id,
        label: `${entry.title}${entry.directory ? ` — ${entry.directory}` : ''}${entry.id === (catalog && catalog.boundSessionID) ? '  (current)' : ''}`,
      })
    }
    if (catalog && catalog.boundSessionID && !options.some((option) => option.value === catalog.boundSessionID)) {
      options.unshift({ value: catalog.boundSessionID, label: `${catalog.boundSessionID}  (current)` })
    }
    return options
  }

  function statusText() {
    const current = state.status
    if (!current) return 'Loading…'
    const selectedMode = mode()
    const liveMode = String(current.remoteMode || 'securejoin')
    const joinMode = selectedMode === 'securejoin'
    const lines = [
      `Configured: ${current.configured ? 'yes' : 'no'}`,
      `Running: ${current.running ? 'yes' : 'no'}`,
      `Remote type: ${liveMode}${liveMode !== selectedMode ? ` (selected: ${selectedMode}, not applied)` : ''}`,
      `Bridge fingerprint: ${current.selfFingerprint || '(none)'}`,
      `Pinned contact: ${current.pinnedContact || '(none)'}`,
      `Pinned contact fingerprint: ${current.pinnedFingerprint || '(none)'}`,
      `Learned contact fingerprint: ${current.learnedFingerprint || '(none)'}`,
      `Established (key known): ${current.established ? 'yes' : 'no'}`,
      ...(joinMode ? [
        `SecureJoin auth present: ${current.secureJoin && current.secureJoin.hasAuth ? 'yes' : 'no'}`,
        `SecureJoin version: ${(current.secureJoin && current.secureJoin.version) || '3'}`,
        `SecureJoin verified: ${current.verified ? 'yes' : 'no'}`,
        `SecureJoin: ${(current.secureJoin && current.secureJoin.status) || 'idle'}`,
      ] : []),
      `Session: ${current.emailDisabled ? 'DISABLED (none bound)' : (current.sessionTitle || current.sessionID || '(none)')}${current.sessionDirectory ? ` — ${current.sessionDirectory}` : ''}`,
      `Session directory: ${current.sessionDirectory || '(unknown)'}`,
      `State: ${current.handshake}`,
      `Last read receipt: ${current.lastReceiptAt ? new Date(current.lastReceiptAt).toLocaleString() : '(none)'}`,
      `Queued replies: ${current.queuedReplies ?? 0}`,
      ...(current.nextReplyRetryAt ? [`Next reply retry: ${new Date(current.nextReplyRetryAt).toLocaleString()}`] : []),
      `Quarantined inbound: ${current.quarantinedInbound ?? 0}`,
      ...(current.lastInboundWarning ? [`Inbound warning: ${current.lastInboundWarning}`] : []),
      `Open questions: ${current.openQuestions ?? 0}`,
      `Unconfirmed question answers: ${current.stalledAnswers ?? 0}`,
      ...(current.lastQuestionWarning ? [`Question warning: ${current.lastQuestionWarning}`] : []),
      `Last push message: ${current.lastPushMessage || '(none)'}`,
      `Last manual interval fetch message: ${current.lastManualFetchMessage || '(none)'}`,
      `Last response: ${current.lastResponsePreview || '(none)'}`,
      ...(current.lastError ? [`Last error: ${current.lastError}`] : []),
    ]
    return lines.join('\n')
  }

  function renderVersion() {
    const editorVersions = EDITOR_KEYS.map((key) => `${key}=${editors[key].Version()}`).join(',')
    return [
      changed.Version(),
      state.loaded ? 1 : 0,
      state.busy ? 1 : 0,
      state.message,
      state.appliedMailKey,
      state.selectedSessionID,
      state.mailTest ? JSON.stringify(state.mailTest) : '',
      JSON.stringify(state.form),
      JSON.stringify(state.settings),
      state.status ? JSON.stringify(state.status) : '',
      state.sessions ? JSON.stringify(state.sessions) : '',
      editorVersions,
    ].join('~')
  }

  function renderPage(view) {
    if (!state.loaded) {
      return ui.col({ w: 'full', pad: 16, gap: 10 }, [
        ui.text(state.message || 'Loading Autocrypt Bridge settings…', { color: state.message ? 'status-danger' : 'text-weak' }),
        ...(state.message
          ? [ui.button({
            text: 'Refresh',
            size: 'small',
            onPress: view.Handler(() => { void refreshManual() }),
          })]
          : []),
      ])
    }

    const readiness = currentReadiness()
    const setupBlocked = !(readiness.steps.find((step) => step.id === 'mail') || {}).done
    const join = joinedProgress()
    const joinCancellable = join.pending || join.failed
    const secureJoinMode = mode() === 'securejoin'
    const busy = state.busy
    const currentMode = mode()

    const field = (key, options = {}) => ui.field({
      editor: editors[key],
      label: options.label || key,
      placeholder: options.placeholder,
      secure: Boolean(options.secure),
      disabled: Boolean(options.disabled),
      size: 'small',
      w: options.w || FIELD_WIDTH,
    })

    const select = (key, options, selected, disabled) => ui.select({
      label: options.label || key,
      value: selected,
      options: options.items,
      disabled: Boolean(disabled),
      w: options.w || 170,
      onChange: view.Handler((ev) => {
        state.form = { ...state.form, [key]: String(ev.value ?? '') }
        changed.Fire()
      }),
    })

    const toggle = (key, label, disabled) => ui.switch({
      label,
      checked: checked(key),
      disabled: Boolean(disabled),
      onChange: view.Handler((ev) => {
        state.form = { ...state.form, [key]: Boolean(ev.checked) }
        changed.Fire()
      }),
    })

    const row = (id, title, description, control) => ui.settingsRow({
      id: String(id),
      title: String(title),
      ...(description === undefined ? {} : { description: String(description) }),
    }, control)

    const section = (title, description, rows, extra = []) => ui.col({ w: 'full', gap: ROW_GAP }, [
      ui.col({ w: 'full', gap: 2 }, [
        ui.text(title, { size: 16, weight: 'semibold', w: 'full', wrap: true }),
        ...(description ? [ui.text(description, { size: 12, color: 'text-weak', w: 'full', wrap: true })] : []),
      ]),
      ui.settingsList({ w: 'full' }, rows.filter(Boolean)),
      ...extra,
    ])

    const guideRows = [
      row(
        'setup',
        'Start here',
        secureJoinMode
          ? '1. Fill Bot address, IMAP and SMTP below. 2. Click Test IMAP + SMTP. 3. Only then paste the invite / fill the pinned contact and SecureJoin fields. 4. Click Save & restart, then Start SecureJoin. Changing any mail field invalidates the test and locks setup again.'
          : '1. Fill Bot address, IMAP and SMTP below. 2. Click Test IMAP + SMTP. 3. Only then enter the pinned contact address and OpenPGP fingerprint. 4. Click Save & restart, then Send Autocrypt request. Changing any mail field invalidates the test and locks setup again.',
      ),
    ]
    if (secureJoinMode) {
      guideRows.push(row(
        'secureJoinConnection',
        'SecureJoin connection',
        `${join.step}${join.pending ? ' — waiting for the contact' : ''}`,
        ui.button({
          text: 'Cancel',
          size: 'small',
          variant: 'danger',
          disabled: busy || !joinCancellable,
          onPress: view.Handler(() => { void cancelJoin() }),
        }),
      ))
    }
    guideRows.push(row('readiness', 'Readiness', readiness.next.label && readiness.next.hint
      ? `Next: ${readiness.next.label} — ${readiness.next.hint}`
      : `Next: ${readiness.next.label}`))

    const guideExtra = [ui.markdown({ source: setupMarkdown(readiness), size: 13 })]
    if (secureJoinMode) guideExtra.push(ui.markdown({ source: join.markdown, size: 13 }))

    const mailRows = [
      row('address', 'Bot address', 'The email address this bridge uses.', field('address', { label: 'Bot address', placeholder: 'bot@example.org' })),
      row('displayName', 'Display name', 'Shown as the sender name in replies.', field('displayName', { label: 'Display name' })),
      row('imapHostRow', 'IMAP host', 'Hostname for incoming mail. Do not include https:// or a path.', field('imapHost', { label: 'IMAP server hostname', placeholder: 'imap.example.org' })),
      row('imapPortRow', 'IMAP port / security', undefined, ui.row({ gap: ROW_GAP }, [
        ui.field({
          editor: editors.imapPort,
          label: 'IMAP port',
          size: 'small',
          w: 95,
        }),
        select('imapSecurity', { label: 'IMAP security', items: SECURITY_OPTIONS, w: 140 }, formValue('imapSecurity'), false),
      ])),
      row('imapUserRow', 'IMAP login', state.settings.hasImapPassword ? 'A password is saved; leave blank to keep it.' : undefined, field('imapUser', { label: 'IMAP user' })),
      row('imapPasswordRow', 'IMAP password', undefined, field('imapPassword', {
        label: 'IMAP password', secure: true, placeholder: state.settings.hasImapPassword ? 'Saved' : 'Required',
      })),
      row('imapMailboxRow', 'IMAP mailbox', undefined, field('imapMailbox', { label: 'IMAP mailbox' })),
      row('smtpHostRow', 'SMTP host', 'Hostname for outgoing replies. Do not include https:// or a path.', field('smtpHost', { label: 'SMTP server hostname', placeholder: 'smtp.example.org' })),
      row('smtpPortRow', 'SMTP port / security', undefined, ui.row({ gap: ROW_GAP }, [
        ui.field({
          editor: editors.smtpPort,
          label: 'SMTP port',
          size: 'small',
          w: 95,
        }),
        select('smtpSecurity', { label: 'SMTP security', items: SECURITY_OPTIONS, w: 140 }, formValue('smtpSecurity'), false),
      ])),
      row('smtpUserRow', 'SMTP login', state.settings.hasSmtpPassword ? 'A password is saved; leave blank to keep it.' : undefined, field('smtpUser', { label: 'SMTP user' })),
      row('smtpPasswordRow', 'SMTP password', undefined, field('smtpPassword', {
        label: 'SMTP password', secure: true, placeholder: state.settings.hasSmtpPassword ? 'Saved' : 'Required',
      })),
      row(
        'testMail',
        'Test mail account',
        state.mailTest
          ? `${state.mailTest.imap ? 'IMAP login OK' : 'IMAP failed'}; ${state.mailTest.smtp ? 'SMTP auth OK' : 'SMTP failed'}${state.mailTest.errors && state.mailTest.errors.length ? ` — ${state.mailTest.errors.join('; ')}` : ''}`
          : `Checks IMAP login and SMTP authentication without sending a message. Run this before ${secureJoinMode ? 'starting SecureJoin' : 'sending an Autocrypt request'}.`,
        ui.button({
          text: 'Test IMAP + SMTP',
          size: 'small',
          loading: busy,
          disabled: busy || !readiness.mailReady,
          onPress: view.Handler(() => { void testMail() }),
        }),
      ),
    ]

    const contactRows = [
      row(
        'remoteMode',
        'Remote type',
        'SecureJoin joins a QR invite supplied by the pinned contact (Delta Chat or any compatible client). Autocrypt is the legacy key-discovery mode.',
        select(
          'remoteMode',
          { label: 'Remote type', items: [
            { value: 'securejoin', label: 'SecureJoin (Delta Chat)' },
            { value: 'autocrypt', label: 'Autocrypt' },
          ], w: 220 },
          currentMode,
          setupBlocked,
        ),
      ),
    ]
    if (secureJoinMode) {
      contactRows.push(
        row(
          'inviteUrl',
          'Contact invite URL / invite fields',
          'Paste the QR URL from the pinned contact. It fills the pin and SecureJoin fields locally; s= is kept locally as the handshake auth code. Display hides the secret and nothing is fetched.',
          field('inviteUrl', {
            label: 'Contact invite URL',
            disabled: setupBlocked,
            placeholder: 'OPENPGP4FPR:FPR#a=you%40example.org&n=Name&s=AUTH&v=3',
            w: 330,
          }),
        ),
        row(
          'fillInvite',
          'Fill fields from invite',
          undefined,
          ui.button({
            text: 'Fill SecureJoin fields',
            size: 'small',
            disabled: busy || setupBlocked || !editors.inviteUrl.Text().trim(),
            onPress: view.Handler(() => { void fillFromInvite() }),
          }),
        ),
      )
    }
    contactRows.push(
      row(
        'pinnedContact',
        'Pinned contact',
        'Required. Only this address may drive OpenCode.',
        field('pinnedContact', {
          label: 'Pinned contact', disabled: setupBlocked, placeholder: 'you@example.org',
        }),
      ),
      row(
        'pinnedFingerprint',
        'Pinned fingerprint',
        secureJoinMode
          ? "Required for both modes. The contact's OpenPGP fingerprint. An invite-style link fills this and the pinned address locally."
          : "Required. Enter the pinned contact's OpenPGP fingerprint manually.",
        field('pinnedFingerprint', {
          label: 'Pinned fingerprint', disabled: setupBlocked, placeholder: '669AE77C…',
        }),
      ),
      row(
        'pinnedContactKey',
        'Pinned public key (optional)',
        state.settings.hasPinnedContactKey
          ? 'A key is saved; leave blank to keep it. It must match the fingerprint.'
          : 'Bootstrap key; otherwise learned during setup.',
        field('pinnedContactKey', {
          label: 'Pinned public key',
          secure: true,
          disabled: setupBlocked,
          placeholder: state.settings.hasPinnedContactKey ? 'Saved' : 'Armored key or base64 keydata',
        }),
      ),
    )

    const secureJoinRows = [
      row(
        'startSecureJoin',
        "Join the contact's invite",
        readiness.canStartSecureJoin
          ? 'Ready. This bridge never creates a QR; it joins the invite supplied by the pinned contact.'
          : `Not ready: ${readiness.next.hint || readiness.next.label}.`,
        ui.button({
          text: 'Start SecureJoin',
          size: 'small',
          loading: busy || join.pending,
          disabled: setupBlocked || !readiness.canStartSecureJoin,
          onPress: view.Handler(() => { void startJoin() }),
        }),
      ),
      row(
        'secureJoinAuth',
        'SecureJoin auth code (s=)',
        state.settings.hasSecureJoinAuth
          ? 'An auth code is saved; leave blank to keep it. Paste a new s= value to replace it.'
          : "Required. The s= auth code from the contact's invite URL.",
        field('secureJoinAuth', {
          label: 'SecureJoin auth code',
          secure: true,
          disabled: setupBlocked,
          placeholder: state.settings.hasSecureJoinAuth ? 'Saved' : 'URL-safe auth code',
        }),
      ),
      row('secureJoinName', 'Invite display name (n=)', "Optional local copy of the name shown in the contact's invite.", field('secureJoinName', { label: 'Invite display name', disabled: setupBlocked })),
      row('secureJoinVersion', 'SecureJoin version (v=)', 'Only contact SecureJoin v3 is supported.', field('secureJoinVersion', { label: 'SecureJoin version', disabled: setupBlocked })),
      row('secureJoinRelays', 'Relay addresses (r=)', 'Optional local copy of invite relay addresses. The bridge still contacts only the pinned address.', field('secureJoinRelays', { label: 'Relay addresses', disabled: setupBlocked })),
      row('secureJoinInviteNumber', 'Legacy invite number (i=/j=)', 'Optional local copy only. v3 uses the auth code above; legacy invite numbers are not used as v3 secrets.', field('secureJoinInviteNumber', { label: 'Legacy invite number', disabled: setupBlocked })),
    ]

    const autocryptRows = [
      row(
        'startHandshake',
        'Autocrypt request',
        readiness.canStartHandshake
          ? 'Ready. Sends a plaintext hello with this bridge’s Autocrypt header.'
          : `Not ready: ${readiness.next.hint || readiness.next.label}.`,
        ui.button({
          text: 'Send Autocrypt request',
          size: 'small',
          loading: busy || String((state.status && state.status.handshake) || '') === 'awaiting-reply',
          disabled: setupBlocked || !readiness.canStartHandshake,
          onPress: view.Handler(() => { void startHandshake() }),
        }),
      ),
      row(
        'requireEncrypted',
        'Reject plaintext inbound mail',
        'When on, only encrypted prompts from the pinned contact are accepted. Replies stay OpenPGP-encrypted whenever the pinned key is known.',
        toggle('requireEncrypted', 'Reject plaintext inbound mail', setupBlocked),
      ),
    ]

    const mailboxRows = [
      row(
        'rescanInbox',
        'Rescan existing mail',
        'Reads mail already in the mailbox, including replies received before the bridge started. Duplicate prompts are ignored.',
        ui.button({
          text: 'Rescan inbox',
          size: 'small',
          disabled: busy || setupBlocked,
          onPress: view.Handler(() => { void rescanInbox() }),
        }),
      ),
      row(
        'deleteAfterRead',
        'Delete mail after processing',
        'When on, each message is expunged from the IMAP server after the bridge handles it successfully. Failed or oversized messages stay in the mailbox.',
        toggle('deleteAfterRead', 'Delete mail after processing', setupBlocked),
      ),
      row(
        'resetContact',
        'Reset learned key',
        readiness.canResetContact
          ? 'Clears the learned key and handshake state. Required when changing the pinned contact.'
          : 'Nothing learned yet. Save & restart first, then reset when changing the pinned contact.',
        ui.button({
          text: 'Reset contact',
          size: 'small',
          variant: 'danger',
          disabled: busy || setupBlocked || !readiness.canResetContact,
          onPress: view.Handler(() => { void resetContact() }),
        }),
      ),
    ]

    const keyRows = [
      row('generateKey', 'Generate key', 'Generate an Ed25519/Cv25519 key on first run if none is imported.', toggle('generateKey', 'Generate key', setupBlocked)),
      row('preferEncryptMutual', 'prefer-encrypt=mutual', undefined, toggle('preferEncryptMutual', 'Prefer mutual encryption', setupBlocked)),
      row('verifyCertificate', 'Verify TLS certificates', undefined, toggle('verifyCertificate', 'Verify TLS certificates', setupBlocked)),
      row('pollIntervalMs', 'Poll interval (ms)', undefined, field('pollIntervalMs', { label: 'Poll interval', disabled: setupBlocked })),
      row(
        'privateKeyArmored',
        'Imported private key',
        state.settings.hasPrivateKey ? 'A private key is saved; leave blank to keep it.' : undefined,
        field('privateKeyArmored', {
          label: 'Imported private key',
          secure: true,
          disabled: setupBlocked,
          placeholder: state.settings.hasPrivateKey ? 'Saved' : 'Armored private key',
          w: 300,
        }),
      ),
      row(
        'keyPassphrase',
        'Key passphrase',
        state.settings.hasKeyPassphrase ? 'A passphrase is saved; leave blank to keep it.' : undefined,
        field('keyPassphrase', {
          label: 'Key passphrase',
          secure: true,
          disabled: setupBlocked,
          placeholder: state.settings.hasKeyPassphrase ? 'Saved' : 'Optional',
        }),
      ),
    ]

    const controlRows = [
      row('emailDecisions', 'Permission decisions by email', 'Allow !approve and !deny for low- and medium-risk OpenCode permission requests.', toggle('emailDecisions', 'Permission decisions by email', setupBlocked)),
      row('emailHighRiskDecisions', 'High-risk decisions by email', 'DANGER: also allow email approval of shell-like actions and file access outside the session project. Off by default.', toggle('emailHighRiskDecisions', 'High-risk decisions by email', setupBlocked)),
      row('emailQuestions', 'Multiple-choice answers by email', 'Allow !answer to complete OpenCode question forms from the phone. Requires OpenCode Desktop to be running.', toggle('emailQuestions', 'Multiple-choice answers by email', setupBlocked)),
      row('emailPeek', 'Session output by email', 'Allow !peek to read recent assistant output.', toggle('emailPeek', 'Session output by email', setupBlocked)),
      row('emailTail', 'Terminal tail by email', 'Allow !tail to read the session terminal tail.', toggle('emailTail', 'Terminal tail by email', setupBlocked)),
      row('emailSendFiles', 'Send project files by email', 'Allow !send to attach a file from the session project directory. Paths outside that project are refused.', toggle('emailSendFiles', 'Send project files by email', setupBlocked)),
      row('emailWatch', 'Session watch subscriptions', 'Allow !watch and !unwatch to email completion, failure and idle notices for a session.', toggle('emailWatch', 'Session watch subscriptions', setupBlocked)),
      row('emailReadReceipts', 'Read receipts', 'Request RFC 8098 read receipts for bridge mail and reply with an encrypted receipt when the pinned contact asks for one.', toggle('emailReadReceipts', 'Read receipts', setupBlocked)),
      row('emailProgress', 'Progressive replies', 'Send throttled working updates while OpenCode is still running. The final mail contains only the text not already mailed.', toggle('emailProgress', 'Progressive replies', setupBlocked)),
      row('emailProgressIntervalMs', 'Progress interval (ms)', 'Minimum gap between progressive mails. Default 20000 (about 180 mails/hour).', field('emailProgressIntervalMs', { label: 'Progress interval', disabled: setupBlocked })),
    ]

    const sessionsRows = [
      row(
        'sessions',
        'Open projects and sessions',
        'Every outbound email carries the session marker in its subject, so Delta Chat replies stay in that OpenCode session. Email commands: !sessions, !session <#n>, !use <#n|id>, !new <title> in <project>, !default, !status.',
      ),
      row(
        'emailSession',
        'Email session',
        'Pick any open session by title, or None to disable the bridge. Switching sends a new email thread whose subject selects that session; replies there continue it. While disabled, incoming prompts are ignored until !use or a new binding.',
        ui.col({ gap: 6, w: 300 }, [
          ui.select({
            label: 'Session',
            options: sessionOptions(),
            value: state.selectedSessionID || ((state.sessions && state.sessions.emailDisabled) ? 'none' : undefined),
            placeholder: 'Choose a session or None',
            disabled: busy || setupBlocked,
            w: 300,
            onChange: view.Handler((ev) => {
              state.selectedSessionID = String(ev.value ?? '')
              changed.Fire()
            }),
          }),
          ui.button({
            text: 'Switch session',
            size: 'small',
            disabled: busy || setupBlocked || !String(state.selectedSessionID || '').trim(),
            onPress: view.Handler(() => { void bindSession() }),
          }),
        ]),
      ),
    ]

    const statusRows = [
      row(
        'currentState',
        'Current state',
        'Use the Setup guide above. Until the mail account and pinned contact are applied and the selected handshake is complete, the bridge stays unconfigured and sends nothing.',
      ),
      row(
        'applyChanges',
        'Apply changes',
        undefined,
        ui.button({
          text: 'Save & restart',
          variant: 'contrast',
          loading: busy,
          disabled: setupBlocked,
          onPress: view.Handler(() => { void save() }),
        }),
      ),
    ]

    return ui.col({ w: 'full', gap: 18, pad: 16 }, [
      section(
        'Setup guide',
        'Start here. Fill the mail account fields, test them, then set up the pinned contact. Everything outside the mail account stays locked until the test passes with the current values; a running bridge with unchanged values counts as tested after a reload.',
        guideRows,
        guideExtra,
      ),
      section('Mail account', undefined, mailRows),
      section('Contact gate', undefined, contactRows),
      ...(secureJoinMode ? [section('SecureJoin setup', undefined, secureJoinRows)] : []),
      ...(!secureJoinMode ? [section('Autocrypt setup', undefined, autocryptRows)] : []),
      section('Mailbox tools', undefined, mailboxRows),
      section('Key and transport', undefined, keyRows),
      section(
        'Remote controls',
        'All commands arrive as encrypted mail from the pinned contact. No shell or arbitrary remote command execution is added.',
        controlRows,
        [
          ui.col({ w: 'full', gap: 6 }, [
            ui.text('Command reference', { weight: 'semibold', w: 'full', wrap: true }),
            ui.text('Reply !help in the encrypted email thread for the live command list and current gate state.', { size: 12, color: 'text-weak', w: 'full', wrap: true }),
            ui.code({
              content: '!sessions · !use <#n|id>|none · !new <title> in <project>\n!default · !status · !help\n!approve <code> once|always · !deny <code> [reason]\n!answer <code> <choice>[,choice][;choice…]\n!peek [session|#n] [count] · !tail [lines]\n!send <project-file> · !watch [session|#n] · !unwatch',
              language: 'text',
              wrap: true,
            }),
          ]),
        ],
      ),
      section('Sessions', undefined, sessionsRows, [
        ui.code({ content: sessionText(), language: 'text', wrap: true }),
      ]),
      section('Status', undefined, statusRows, [
        ui.code({ content: statusText(), language: 'text', wrap: true }),
        ...(state.message
          ? [ui.text(state.message, { size: 12, color: 'status-danger', selectable: true, w: 'full', wrap: true })]
          : []),
      ]),
    ])
  }

  ctx.AddSettingsPage({
    id: 'autocrypt-bridge',
    title: 'Autocrypt Bridge',
    description: 'Drive OpenCode from an OpenPGP-capable email client over IMAP/SMTP, gated by one pinned contact and fingerprint.',
    entries: [
      { id: 'setup', title: 'Setup guide', keywords: 'wizard checklist securejoin invite url qr fill apply ready' },
      { id: 'address', title: 'Bot address', keywords: 'imap smtp email' },
      { id: 'pinnedContact', title: 'Pinned contact', keywords: 'fingerprint gate openpgp' },
      { id: 'remoteMode', title: 'Remote type', keywords: 'securejoin deltachat autocrypt invite url qr' },
      { id: 'sessions', title: 'Open sessions', keywords: 'session project routing' },
      { id: 'emailSession', title: 'Email session', keywords: 'session project binding switch' },
      { id: 'emailDecisions', title: 'Remote controls', keywords: 'permission decision question answer watch danger' },
      { id: 'emailHighRiskDecisions', title: 'High-risk email approval', keywords: 'danger shell file access' },
      { id: 'emailReadReceipts', title: 'Read receipts', keywords: 'mdn receipt confirmation' },
      { id: 'emailProgress', title: 'Progressive replies', keywords: 'partial streaming updates working' },
      { id: 'deleteAfterRead', title: 'Delete after processing', keywords: 'imap expunge mailbox cleanup' },
    ],
    renderActions: (view) => view.Memo('actions', `${changed.Version()}:${state.busy ? 1 : 0}`, () => ui.button({
      text: 'Refresh',
      size: 'small',
      loading: state.busy,
      onPress: view.Handler(() => { void refreshManual() }),
    })),
    render: (view) => view.Memo('autocrypt-bridge-settings', renderVersion(), () => renderPage(view)),
  })

  ctx.AddCommand({
    id: 'bind-session',
    title: 'Switch email bridge to this session',
    description: 'Send a new email thread that switches Delta Chat to this OpenCode session.',
    keywords: 'autocrypt email bridge bind session mail',
    section: 'session',
    requiresSession: true,
    enabled: () => Boolean(Sessions.Routed()),
    run: () => {
      const current = Sessions.Routed()
      if (current) return bindCurrentSession(String(current.id))
      return undefined
    },
  })

  ctx.AddCommand({
    id: 'disable-email-bridge',
    title: 'Disable email bridge',
    description: 'Unbind the email session so incoming prompts are ignored until !use or a new binding.',
    keywords: 'autocrypt email bridge disable off none session',
    section: 'session',
    run: () => disableEmailBridge(),
  })

  ctx.AddSlot({
    id: 'session-email-menu',
    at: 'session.location.menu',
    order: 20,
    render: (view, props) => {
      const sessionID = props && props.sessionId ? String(props.sessionId) : ''
      if (!sessionID) return null
      return view.Memo('session-email-menu', `${sessionID}:${changed.Version()}`, () => ui.button({
        text: 'Switch email to this session',
        variant: 'ghost',
        size: 'small',
        w: 'full',
        onPress: view.Handler(() => { void bindCurrentSession(sessionID) }),
      }))
    },
  })

  task.spawn(async () => {
    await loadInitial()
    while (!task.signal.aborted) {
      await task.wait(5)
      if (task.signal.aborted) break
      await pollBackground()
    }
  })

  Server.Connected.Connect((connected) => {
    if (connected) task.spawn(() => pollBackground())
  })
})
