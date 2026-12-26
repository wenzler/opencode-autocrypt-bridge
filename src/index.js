import { Plugin } from '@opencode/plugin'
import { createBridge } from './bridge.js'
import { loadConfig, loadMailConfig } from './config.js'
import { testMailAccount as testMailAccountTransport } from './mail.js'
import { BridgeRpc } from './rpc.js'
import { formatSessionDirectory } from './session.js'
import { applySettingValues, settingsView, storedSettings } from './settings.js'

const PLUGIN_VERSION = '0.5.43'
const STORAGE_KEY = 'autocrypt.settings'
const RUNTIME_KEY = Symbol.for('opencode-autocrypt-bridge.runtime')

function explicitSecret(input, key) {
  const value = input?.[key]
  return value !== undefined && value !== null && String(value) !== ''
}

function imapDestinationChanged(before, after) {
  return Boolean(after.host) && (
    before.host !== after.host
    || before.port !== after.port
    || before.security !== after.security
    || before.user !== after.user
    || before.verifyCertificate !== after.verifyCertificate
  )
}

function smtpDestinationChanged(before, after) {
  return Boolean(after.host) && (
    before.host !== after.host
    || before.port !== after.port
    || before.security !== after.security
    || before.user !== after.user
    || before.verifyCertificate !== after.verifyCertificate
  )
}

/**
 * OpenCode can load a plugin more than once (hot reload / GUI attach), and an
 * older RPC registration can keep answering calls after a newer load. All RPC
 * and tool handlers therefore read the one current runtime from this global
 * slot instead of closing over the runtime of their own plugin load.
 */
function runtimeSlot() {
  if (!globalThis[RUNTIME_KEY]) {
    globalThis[RUNTIME_KEY] = { token: null, stop: null, runtime: null }
  }
  return globalThis[RUNTIME_KEY]
}

export default Plugin.define({
  id: 'autocrypt-bridge',
  async setup(ctx) {
    return setupInstance(ctx, runtimeSlot())
  },
})

async function setupInstance(ctx, slot) {
  const token = {}
  const previousStop = slot.stop
  slot.token = token
  slot.stop = null
  // Start the previous bridge's stop synchronously (it captures its runtime
  // before the first await), then hide the old runtime during the async stop
  // so in-flight RPC handlers cannot restart it.
  const stopping = previousStop ? Promise.resolve(previousStop()) : Promise.resolve()
  slot.runtime = null
  await stopping
  if (slot.token !== token) return async () => {}

  const stored = storedSettings(await ctx.storage.get(STORAGE_KEY))
  if (slot.token !== token) return async () => {}
  const runtime = {
    ctx,
    options: ctx.options || {},
    optionValues: storedSettings(ctx.options || {}),
    stored,
    cfg: null,
    bridge: null,
    registration: null,
    configError: '',
    restartQueue: Promise.resolve(),
  }

  const statusView = (status, current = slot.runtime) => ({
    pluginVersion: PLUGIN_VERSION,
    running: false,
    remoteMode: 'securejoin',
    emailDisabled: false,
    address: '',
    selfFingerprint: '',
    pinnedContact: '',
    pinnedFingerprint: '',
    learnedFingerprint: '',
    established: false,
    verified: false,
    handshake: 'idle',
    secureJoin: {
      status: 'idle', address: '', fingerprint: '', hasAuth: false, name: '', version: '3', createdAt: 0,
    },
    lastError: '',
    sessionID: '',
    sessionTitle: '',
    sessionDirectory: '',
    sessionProjectID: '',
    openQuestions: 0,
    stalledAnswers: 0,
    lastQuestionWarning: '',
    lastPushMessage: '',
    lastManualFetchMessage: '',
    lastResponsePreview: '',
    debugMode: false,
    ...status,
    configured: Boolean(current?.cfg),
  })

  const visibleValues = (current = slot.runtime) => ({ ...current.optionValues, ...current.stored })

  const unconfiguredStatus = (current = slot.runtime) => {
    const view = settingsView(visibleValues(current))
    return statusView({
      address: view.address,
      pinnedContact: view.pinnedContact,
      pinnedFingerprint: view.pinnedFingerprint,
      secureJoin: {
        status: 'unconfigured',
        address: view.pinnedContact,
        fingerprint: view.pinnedFingerprint,
        hasAuth: Boolean(view.hasSecureJoinAuth),
        name: view.secureJoinName,
        version: view.secureJoinVersion || '3',
        createdAt: 0,
      },
      handshake: 'unconfigured',
      lastError: current.configError || 'Finish setup in Settings → Autocrypt Bridge',
    }, current)
  }

  // Bridge status callbacks call emit(status); RPC notifications call
  // emit(name, payload). Both go through the current registration.
  const emit = (name, data) => {
    const current = slot.runtime
    if (!current?.registration) return
    const eventName = typeof name === 'string' ? name : 'status'
    const payload = typeof name === 'string' ? data : statusView(name, current)
    if (!payload) return
    void current.registration.events.emit(eventName, payload).catch(() => {})
  }

  const currentStatus = async () => {
    const current = slot.runtime
    if (!current) return statusView({ lastError: 'Autocrypt Bridge is not loaded' })
    return current.bridge
      ? statusView(await current.bridge.getStatus(), current)
      : unconfiguredStatus(current)
  }

  /** Start the bridge when settings are complete; otherwise stay UI-configurable. */
  const stopBridge = async (current = slot.runtime) => {
    if (!current) return
    const bridge = current.bridge
    if (current.bridge === bridge) current.bridge = null
    if (slot.runtime === current && slot.stop === stopBridge) slot.stop = null
    if (bridge) await bridge.stop()
  }

  const stillCurrent = (current, guarded) => (
    slot.runtime === current && (!guarded || slot.token === token)
  )

  const restartRuntime = async (current, guarded) => {
    if (!stillCurrent(current, guarded)) {
      return slot.runtime ? restart(false) : currentStatus()
    }
    await stopBridge(current)
    if (!stillCurrent(current, guarded)) {
      return slot.runtime ? restart(false) : currentStatus()
    }
    try {
      current.stored = storedSettings(await current.ctx.storage.get(STORAGE_KEY))
    } catch (error) {
      if (stillCurrent(current, guarded)) {
        current.cfg = null
        current.configError = error.message
        emit(unconfiguredStatus(current))
      }
      return currentStatus()
    }
    if (!stillCurrent(current, guarded)) {
      return slot.runtime ? restart(false) : currentStatus()
    }

    let cfg
    let bridge
    try {
      cfg = loadConfig({ ...current.options, ...current.stored }, process.env)
      bridge = await createBridge(current.ctx, cfg, {
        onStatus: emit,
        onQuestion: (question) => emit('question', question),
        onQuestionAnswer: (answer) => emit('questionAnswer', answer),
      })
    } catch (error) {
      if (stillCurrent(current, guarded)) {
        current.cfg = null
        current.configError = error.message
        emit(unconfiguredStatus(current))
      }
      return currentStatus()
    }
    if (!stillCurrent(current, guarded)) {
      await bridge.stop()
      return slot.runtime ? restart(false) : currentStatus()
    }

    current.cfg = cfg
    current.configError = ''
    current.bridge = bridge
    try {
      await bridge.start()
    } catch (error) {
      if (current.bridge === bridge) current.bridge = null
      await bridge.stop().catch(() => {})
      if (stillCurrent(current, guarded)) {
        current.cfg = null
        current.configError = error.message
        emit(unconfiguredStatus(current))
      }
      return currentStatus()
    }
    if (!stillCurrent(current, guarded)) {
      if (current.bridge === bridge) current.bridge = null
      await bridge.stop()
      return slot.runtime ? restart(false) : currentStatus()
    }
    slot.stop = stopBridge
    return currentStatus()
  }

  /**
   * Rebuild the mail bridge from stored settings. All restarts for one runtime
   * are serialized; guarded setup restarts also verify token/runtime ownership
   * after every await so an older async load cannot overwrite a newer one.
   */
  const restart = (guarded = false) => {
    const current = slot.runtime
    if (!current) return currentStatus()
    const next = current.restartQueue.then(
      () => restartRuntime(current, guarded),
      () => restartRuntime(current, guarded),
    )
    current.restartQueue = next.catch(() => {})
    return next
  }

  runtime.registration = await ctx.rpc.register(BridgeRpc, {
    getSettings: async () => settingsView(visibleValues()),
    updateSettings: async (input) => {
      const current = slot.runtime
      const inputValues = input || {}
      const previousConfig = loadMailConfig(visibleValues(current), process.env)
      const values = applySettingValues(current.stored, inputValues)
      const nextConfig = loadMailConfig({ ...current.optionValues, ...values }, process.env)
      // Never carry a saved/environment password over to a destination chosen
      // by a settings edit; require the new password to be entered explicitly.
      if (
        imapDestinationChanged(previousConfig.imap, nextConfig.imap)
        && previousConfig.imap.password
        && !explicitSecret(inputValues, 'imapPassword')
      ) {
        throw new Error('Re-enter the IMAP password when changing server settings')
      }
      if (
        smtpDestinationChanged(previousConfig.smtp, nextConfig.smtp)
        && previousConfig.smtp.password
        && !explicitSecret(inputValues, 'smtpPassword')
      ) {
        throw new Error('Re-enter the SMTP password when changing server settings')
      }
      // Incomplete settings are allowed to persist so the GUI can be filled
      // in stages. loadConfig() in restart() is the hard gate: no bridge is
      // created until the pinned contact and transport are valid.
      await current.ctx.storage.set(STORAGE_KEY, values)
      current.stored = values
      return restart()
    },
    getStatus: currentStatus,
    testMailAccount: async (input = {}) => {
      const current = slot.runtime
      const inputValues = input || {}
      const previousConfig = loadMailConfig(visibleValues(current), process.env)
      // Reuse the same merge rules as a settings save: blank secret inputs and
      // the redacted invite URL keep their effective values.
      const merged = applySettingValues(visibleValues(current), inputValues)
      const nextConfig = loadMailConfig(merged, process.env)
      const skipImap = imapDestinationChanged(previousConfig.imap, nextConfig.imap)
        && Boolean(previousConfig.imap.password)
        && !explicitSecret(inputValues, 'imapPassword')
      const skipSmtp = smtpDestinationChanged(previousConfig.smtp, nextConfig.smtp)
        && Boolean(previousConfig.smtp.password)
        && !explicitSecret(inputValues, 'smtpPassword')
      const result = await testMailAccountTransport(nextConfig, { skipImap, skipSmtp })
      if (skipImap) result.errors.push('IMAP: re-enter the password to test changed server settings')
      if (skipSmtp) result.errors.push('SMTP: re-enter the password to test changed server settings')
      return result
    },
    startSecureJoin: async () => {
      if (!slot.runtime?.bridge) throw new Error('Autocrypt Bridge is not configured')
      return slot.runtime.bridge.startSecureJoin()
    },
    cancelSecureJoin: async () => {
      if (!slot.runtime?.bridge) throw new Error('Autocrypt Bridge is not configured')
      return slot.runtime.bridge.cancelSecureJoin()
    },
    startHandshake: async () => {
      if (!slot.runtime?.bridge) throw new Error('Autocrypt Bridge is not configured')
      return slot.runtime.bridge.startHandshake()
    },
    rescanInbox: async () => {
      if (!slot.runtime?.bridge) throw new Error('Autocrypt Bridge is not configured')
      return slot.runtime.bridge.rescanInbox()
    },
    resetContact: async () => {
      if (!slot.runtime?.bridge) throw new Error('Autocrypt Bridge is not configured')
      return slot.runtime.bridge.resetContact()
    },
    listSessions: async () => (slot.runtime?.bridge
      ? slot.runtime.bridge.listSessions()
      : { sessions: [], projects: [], boundSessionID: '', emailDisabled: false }),
    bindSession: async (input) => {
      if (!slot.runtime?.bridge) throw new Error('Autocrypt Bridge is not configured')
      return slot.runtime.bridge.bindSession(input.sessionID)
    },
    createSession: async (input) => {
      if (!slot.runtime?.bridge) throw new Error('Autocrypt Bridge is not configured')
      const result = await slot.runtime.bridge.createAndBindSession(input.title, input.directory)
      return result.status
    },
    reportQuestionReply: async (input) => {
      if (!slot.runtime?.bridge) throw new Error('Autocrypt Bridge is not configured')
      await slot.runtime.bridge.confirmQuestionReply({
        formID: input.formID,
        ok: Boolean(input.ok),
        error: String(input.error || ''),
      })
      return { accepted: true }
    },
    getDebugLog: async (input = {}) => {
      if (!slot.runtime?.bridge) {
        return { enabled: false, entries: [], next: 0, selfTest: null }
      }
      return slot.runtime.bridge.getDebugLog(input)
    },
    clearDebugLog: async () => {
      if (slot.runtime?.bridge) slot.runtime.bridge.clearDebugLog()
      return { accepted: true }
    },
    runSelfTest: async (input = {}) => {
      if (!slot.runtime?.bridge) throw new Error('Autocrypt Bridge is not configured')
      return slot.runtime.bridge.runSelfTest(input)
    },
  })
  if (slot.token !== token) {
    await runtime.registration.dispose().catch(() => {})
    return async () => {}
  }

  const tool = await ctx.tool.transform((editor) => {
    editor.add({
      name: 'autocrypt_send_file',
      description: 'Send a file from the current project as an OpenPGP/MIME attachment to this session’s email contact.',
      input: {
        type: 'object',
        properties: {
          path: { type: 'string', description: 'Project-relative or absolute file path' },
          text: { type: 'string', description: 'Optional caption' },
        },
        required: ['path'],
        additionalProperties: false,
      },
      execute: async (input, context) => {
        if (!slot.runtime?.bridge) return { content: 'The Autocrypt bridge is not configured' }
        return slot.runtime.bridge.sendFile({
          sessionID: context.sessionID,
          filePath: input.path,
          text: input.text,
        })
      },
    })
    editor.add({
      name: 'autocrypt_sessions',
      description: 'List open OpenCode projects and sessions when an email asks which session or project is active.',
      input: { type: 'object', properties: {}, additionalProperties: false },
      execute: async () => {
        if (!slot.runtime?.bridge) return { content: 'The Autocrypt bridge is not configured' }
        const catalog = await slot.runtime.bridge.listSessions()
        return { content: formatSessionDirectory(catalog, catalog.boundSessionID, catalog.emailDisabled) }
      },
    })
  })
  if (slot.token !== token) {
    await tool.dispose().catch(() => {})
    await runtime.registration.dispose().catch(() => {})
    return async () => {}
  }

  slot.runtime = runtime
  await restart(true)

  let disposed = false
  const dispose = async () => {
    if (disposed) return
    disposed = true
    // A superseded plugin load must not tear down the newer runtime or its
    // registrations; stale handlers now delegate to slot.runtime anyway.
    if (slot.runtime !== runtime || slot.token !== token) return
    await stopBridge(runtime)
    if (slot.runtime !== runtime || slot.token !== token) return
    await tool.dispose()
    await runtime.registration.dispose()
    if (slot.runtime !== runtime || slot.token !== token) return
    slot.token = null
    if (slot.stop === stopBridge) slot.stop = null
    slot.runtime = null
  }
  return dispose
}
