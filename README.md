# opencode-autocrypt-bridge

An OpenCode **V2** plugin that drives OpenCode from a standard OpenPGP-capable email client over IMAP + SMTP. It ships a server plugin, an RPC contract, and an OpenCode Desktop settings page delivered as a Psychoscript GUI plugin (`gui/`).

Design rules:

- **Two remote modes:** SecureJoin joins the pinned contact's invite (Delta Chat or any compatible client) and verifies both keys; Autocrypt (legacy) discovers keys from `Autocrypt:` headers. Both use OpenPGP/MIME (RFC 3156). `Chat-Version: 1.0` is only a display-compatibility marker, not a handshake signal.
- **Hard gate:** `pinnedContact` plus the contact's OpenPGP `pinnedFingerprint` are mandatory in both modes. Messages from any other address are rejected before attachments are written.
- **Fail-closed outbound encryption:** commands, receipts, session notices and file sends refuse to send when no trusted pinned OpenPGP key is available. Only the explicit Autocrypt connect request is cleartext. Changing the pinned contact, fingerprint, remote mode or SecureJoin auth code clears learned peer trust, handshake state and queued mail so the old key/identity cannot keep receiving mail.
- **Autocrypt headers stay on:** every outbound message keeps its own `Autocrypt:` header, including after the key has been learned. Autocrypt is stateful, so peers use these headers to track key state, rotations, and recovery. It does not re-run establishment or weaken the pin.
- **Same-fingerprint key refresh:** if a peer sends refreshed keydata with the same pinned fingerprint (for example new self-signatures or a valid subkey), the bridge verifies the primary key and subkey bindings, accepts the update, and stores the refreshed keydata. A different fingerprint or invalid keydata is still rejected. Cleartext `Keyupdate` reports refresh the pinned key silently and never appear as chat or drive OpenCode.
- **Delta Chat wire compatibility:** encrypted mail uses the Delta Chat minimal outer layout (bare `From`, randomized `Date`, hidden recipients, placeholder subject, shared `Message-ID`) and protected inner headers (`protected-headers="v1"; hp="cipher"`) with `HP-Outer` copies and the sender `Autocrypt` key only inside encryption. MDNs follow RFC 8098/Delta Chat §16.2, symmetric SecureJoin requests use salted S2K without a self-copy, and incoming protected/hidden headers are validated with the pinned-contact gate.
- **Invites come from the contact:** the bridge never generates a QR. A pasted invite URL (or manually entered fields) supplies the inviter's fingerprint/address/name and the `s=` auth code. The auth code is kept only in local settings and used solely for the IMAP/SMTP handshake; no URL is fetched.
- **No website calls:** the plugin never fetches the domain in an invite URL. All traffic is IMAP/SMTP to the configured mail host.
- **Session-aware email:** every outbound subject carries `[session:ses_…]`. Delta Chat keeps that subject on replies, so the bridge returns to the same OpenCode session even across projects. Threading headers and explicit email commands are also supported.
- **Guided setup:** the GUI starts with a numbered instruction, verifies IMAP/SMTP login separately, locks every other control until those exact mail values pass the test, and shows cancelable SecureJoin wire progress. Editing any mail field invalidates the test and re-locks setup.
- **Mail diagnostics:** the status view and settings page show the last IDLE push message, the last manual interval-fetch message, and about the first 64 characters of the last response.
- **Debug mode:** an opt-in local trace records a bounded, secret-redacted view of IMAP, routing, session events, progressive output, outbound mail and receipts. Loopback self-tests use one-time nonces to exercise the full mail path through the bridge's own account without weakening the pinned-contact gate or normal mail handling.
- **Optional mailbox cleanup:** with **Delete mail after processing** enabled, the bridge expunges each message from IMAP only after handling it successfully. Failures and oversized messages stay in the mailbox.
- **No remote shell:** encrypted email can answer OpenCode permission requests, answer native multiple-choice question forms, read session output, send project files, and subscribe to session notices. It never exposes arbitrary shell execution.
- **Ported transport:** IMAP IDLE/checkpoint and SMTP sending patterns are adapted from the MIT-licensed [`opencode-email-sync`](https://github.com/Sponn/opencode-email-sync).

## Install

Requires Node.js 20 or newer for the bundled IMAP/SMTP/parser dependencies.

### 1. Install the plugin directory

```sh
mkdir -p ~/.config/opencode/plugins
cd ~/.config/opencode/plugins
git clone <this-repository> autocrypt-bridge
cd autocrypt-bridge
npm install
npm run build
```

`npm run build` bundles only the server entry into `dist/index.cjs`. The Desktop GUI is not built: OpenCode Desktop loads `gui/` directly as a Psychoscript plugin folder using `gui/plugin.toml` (entry `gui/init.js`, plus the local CommonJS module `gui/helpers.js`). The package exports `./gui-experimental` as `./gui/plugin.toml` and publishes `gui` through `files`. Keep every GUI file under 2 MiB and ES2021-compatible; there is no legacy `dist/gui-experimental.cjs` bundle.

### 2. Register it in global OpenCode config

OpenCode Desktop loads GUI plugins from the **global** `~/.config/opencode/opencode.jsonc`:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": [
    {
      "package": "/home/YOU/.config/opencode/plugins/autocrypt-bridge"
    }
  ]
}
```

That is the whole one-time registration. Open **Settings → Autocrypt Bridge** and fill everything there; the plugin loads even before any settings exist and stays `unconfigured` until the required fields are valid. If you prefer, the same fields can be prefilled in the `options` object or with `AC_*` environment variables; GUI-saved values override both.

On first run, Desktop asks you to enable the plugin and lists its source and requested capability. The GUI requests `server-write` because `Server.RpcAsync` on OpenCode/Rune 2.6.3 is gated by it; the manifest targets Psychoscript contract `1.21`. Approval is tied to the SHA-256 hash of the plugin files, so editing or redeploying those files can trigger the prompt again. Confirm the GUI switch is on under **Settings → Extensions → Plugins**.

Use absolute paths. Ports **993 (IMAP)** and **465 (SMTP submission)** are implicit TLS, so set `imapSecurity`/`smtpSecurity` to `tls`. Use `starttls` only with servers that offer STARTTLS on ports such as 143/587.

### 3. Start OpenCode Desktop

OpenCode Desktop loads the plugin and **Settings → Autocrypt Bridge** appears. Config edits reload live; the GUI can be reloaded from **Settings → Extensions → Plugins** (or desktop `--plugin-hot`). If the page is missing:

- confirm `gui/plugin.toml`, `gui/init.js`, `gui/helpers.js` and `dist/index.cjs` exist (`npm run build` rebuilds only the server bundle);
- confirm the package's `./gui-experimental` export points to `./gui/plugin.toml` and `gui/` is included in the published files;
- confirm the plugin is registered in the global config, not only a project config;
- check **Settings → Extensions → Plugins** to ensure the plugin GUI is enabled and has no approval or manifest error;
- run `opencode-desktop --plugin-index` to see where each plugin loads from, its state, and its contributions. Legacy `dist/gui-experimental.cjs` bundles are ignored by current Desktop/Rune.

When upgrading from a version that still shipped `dist/gui-experimental.cjs`, restart the OpenCode server once after replacing the files: a running server can cache the old package `exports` and keep logging an invalid `./gui-experimental` target until it re-reads `package.json`.

## Establish the pinned contact

Choose **Remote type** in the GUI first. Pinning is common to both modes. In SecureJoin the invite's leading fingerprint and `a=` address are the pinned contact (the invite issuer); the bridge offers its own fingerprint only inside the encrypted handshake as the joiner. The bridge never creates an invite, so it cannot make itself the pinned contact.

The **Setup guide** section is the intended path, especially when changing the pinned contact:

1. Fill the mail account fields and click **Test IMAP + SMTP**. This checks login only; it sends nothing. Until it succeeds with the current values, every other control in Settings is locked.
2. In SecureJoin, paste the invite URL and click **Fill SecureJoin fields**, or enter the pinned address, fingerprint and auth code manually. In Autocrypt, only the pinned address and fingerprint are shown.
3. Click **Save & restart**. Handshake actions stay disabled until the live bridge uses these exact pinned values.
4. If a different contact was pinned before, click **Reset contact** to clear the old learned key and handshake state.
5. Click **Start SecureJoin** (or **Send Autocrypt request** in legacy mode). A spinner and checklist show `vc-request-pubkey` sent, `vc-pubkey` received, `vc-request-with-auth` sent, and `vc-contact-confirm` received. **Cancel** aborts a pending join and ignores late replies until you start again. **Rescan inbox** picks up replies delayed by greylisting.

### SecureJoin (contact invite, default)

1. In Delta Chat (or another SecureJoin client), show the invite QR for the contact that is allowed to drive OpenCode. Paste its URL into **Contact invite URL** and choose **Fill SecureJoin fields**, or enter every field manually: pinned fingerprint, pinned address, `s=` auth code, `n=` name, `v=` version and optional relay/legacy fields.
2. Choose **Start SecureJoin**. The bridge sends a symmetrically encrypted `vc-request-pubkey` to **only the pinned address**, using `securejoin/<pinned fingerprint>/<auth code>`.
3. The invite issuer replies with a signed, symmetrically encrypted `vc-pubkey`. The bridge accepts its key only when that signature and fingerprint match `pinnedFingerprint`.
4. The bridge sends a signed, encrypted `vc-request-with-auth` containing the invite auth code and the bridge's own fingerprint.
5. The issuer sends a signed, encrypted `vc-contact-confirm`. The bridge marks the contact verified and immediately sends one encrypted welcome mail with the live command list. While an auth code is configured and the handshake is pending, no normal mail drives OpenCode; after verification, plaintext is ignored.

The auth code is stored locally and hidden in the GUI. It is never sent outside the encrypted handshake. Group and broadcast invites are rejected; this bridge is a one-to-one remote control, not a group member.

### Autocrypt (legacy)

1. On startup, if no key is known for the pinned contact, the bridge sends one plaintext **Connect …** message carrying its own `Autocrypt:` header (at most once per day).
2. The pinned contact replies with an `Autocrypt:` header containing its public key.
3. The bridge computes the key's OpenPGP fingerprint and accepts it **only** if it matches `pinnedFingerprint`.
4. The bridge stores the key, marks the contact established, and immediately sends a signed + encrypted OpenPGP/MIME confirmation. That first message includes the live `!help` command list.
5. All subsequent replies from OpenCode are signed and encrypted to that key. The outbound `Autocrypt:` header remains present on every message.

Use **Send Autocrypt request** to trigger the hello again, and optionally enable **Reject plaintext inbound mail** after the key is known. **Reset contact** removes the learned key and returns the bridge to `idle`. Changing the pinned contact/fingerprint, remote mode or SecureJoin auth code also resets learned trust and queued mail automatically; re-establish the contact before expecting encrypted replies.

Cleartext handshake mail includes `Chat-Version: 1.0`; encrypted mail carries it only inside the protected inner headers (except the §18.4 symmetric `vc-request-pubkey` inner shape, which also carries it protected). It is only a display-compatibility marker, not a handshake signal. Encrypted outbound mail follows Delta Chat §5.3: the outer message keeps only bare `From`, randomized `Date`, hidden-recipient `To`, placeholder `Subject`, the shared `Message-ID`, and the encrypted MIME wrapper. The real `From`, `To`, `Subject`, `Date`, thread headers, `Autocrypt` key, `Chat-Version`, receipt requests and `X-OpenCode-*` notices live inside the encrypted MIME entity under `protected-headers="v1"; hp="cipher"`, alongside `HP-Outer` copies of the outer routing headers. Delta Chat routes and confirms from those authenticated inner headers; ordinary clients that ignore protected headers show the placeholder outer subject until decryption. Messages with no attachments are emitted as a single `text/plain` inner part, and attachments are wrapped in `multipart/mixed` with the text part first.

## Session routing

The bridge is aware of all OpenCode sessions visible to the server, grouped by project directory. Routing priority for an inbound email is:

1. an explicit command on the first line (`!use`, `!new`, `!default`);
2. the `[session:ses_…]` marker in the subject;
3. `In-Reply-To` / `References` matching a message the bridge previously sent;
4. the contact-specific `Autocrypt: <contact>` catch-all session, created on first use.

All outbound replies replace any stale marker with the session actually used, so a Delta Chat reply keeps pointing at the right session. Opening OpenCode never changes that binding; only an explicit switch does. The subject may look like:

```text
Re: Build the parser [session:ses_de802e102]
```

Send these commands from the pinned contact. They are IRC-style leading `!` lines, are encrypted like any other prompt, and `!help` returns the live list with the current gate state.

| Command | Meaning | Gate |
|---|---|---|
| `!sessions` | List open projects and numbered sessions (`#1`, `#2`, …); aliases: `!list`, `!projects` | always |
| `!use <#n\|session-id> [question]` | Continue this email thread in another session; remaining text becomes the prompt. Alias: `!session` | always |
| `!use none [question]` | Disable email control: no session is bound and prompts are ignored until `!use <#n\|session>` or a GUI binding. Aliases: `off`, `disable` | always |
| `!new <title> in <project-directory>` | Create a session in a listed project and use it for this thread. Alias: `!create` | always |
| `!default` | Return this thread to the contact's catch-all session. Alias: `!reset` | always |
| `!queue <instruction>` | Force queue delivery behind the current run, preserving multiline instructions | always |
| `!steer <instruction>` | Force steer delivery into the active run before its next model call, preserving multiline instructions | always |
| `!status` | Show the bound session, encryption state, and remote-control gates | always |
| `!help` | Show the full command list and gate state; aliases: `!commands`, `!shortcuts` | always |
| `!approve <code> once\|always` | Answer a stalled OpenCode permission request. Alias: `!decide` | permission decisions |
| `!deny <code> [reason]` | Reject a permission request, with optional feedback. Alias: `!reject` | permission decisions |
| `!answer <code> <choice>[,choice][;choice…]` | Answer a native multiple-choice question form | questions |
| `!peek [session-id\|#n] [count]` | Read recent assistant output from a session | session output |
| `!tail [lines]` | Read the session terminal tail | terminal tail |
| `!send <project-file>` | Attach a file from the session project directory | file sending |
| `!watch [session-id\|#n]` | Email completion, failure, idle and decision notices for a session | watch |
| `!unwatch` | Stop notices for this contact | watch |

The `#n` numbers are stable per session and are never reused after a session is retired. A project/session keeps the number shown by `!sessions` even when recency changes; new sessions get the next unused number.

A bound `None` session disables the bridge: `!help`, `!sessions`, `!status`, `!unwatch`, `!use` and `!new` still work, but normal prompts are ignored and event/watch mail is suppressed. Replies to pending decision/question codes are rejected while disabled. Watches are cleared when the bridge is disabled; `!use <session>` from that state re-enables the bridge.

Session switches affect the email thread, not any global default. Use **Settings → Autocrypt Bridge → Email session** to pick an open session by title or **None** to disable; switching sends a new email thread with a fresh subject so Delta Chat continues in that session. While working in a session you can also run **Switch email bridge to this session** from the command palette, or use the project/location menu’s **Switch email to this session** item. A message with no session marker falls back to the contact's internal `Autocrypt: <contact>` catch-all. New sessions are created from the Desktop UI or with `!new <title> in <project>` from email. The agent also gets an `autocrypt_sessions` tool so it can answer questions about open projects live.

## Stalled decisions and multiple-choice questions

When OpenCode asks for a permission decision, the bridge emails the pinned contact a short `D-…` code, the action, the resources, and a risk label. Reply with `!approve` or `!deny`. The bridge calls `ctx.permission.reply`, so the desktop session continues instead of waiting forever.

Shell-like actions and access outside the session's project directory are **HIGH RISK**. They are shown in the email but refused from the phone unless **High-risk decisions by email** is explicitly enabled in the GUI. There is no `!exec`, `!sh`, or other arbitrary remote-command path.

OpenCode's native question tool appears as a `form.created` event with `metadata.kind === "question"`. The bridge converts its fields into a numbered menu and emails it with another short code. Reply `!answer CODE 1` (or `1;2,3` for several questions, commas for multi-select). The server plugin completes the form directly through `ctx.session.form.reply`; older hosts that lack that server API fall back to the encrypted `questionAnswer` RPC event forwarded by the GUI. If the fallback is not confirmed within 30 seconds, the bridge mails an error with a retry hint and clears the pending submission so `!answer` can be retried. Each accepted submission produces at most one terminal notice on the same email thread: completed, or failed/cancelled with a retry hint. Duplicate `!answer` deliveries and duplicate `session.form.reply` calls are ignored, so one submission never produces both a completion and an error mail. The status and settings page show open questions, unconfirmed answers and the last question warning, so a stalled answer cannot hide behind a generic running state.

Read receipts follow **RFC 8098** (the current MDN standard, obsoleting RFC 3798) with Delta Chat's `Chat-Disposition-Notification-To` extension alongside the standard `Disposition-Notification-To` header. Every encrypted outbound mail asks the pinned contact for a receipt; requests on unprotected outer headers are ignored for encrypted/protected mail. Every accepted inbound request gets one encrypted, signed `multipart/report` MDN following Delta Chat §16.2: the first `text/plain` part says exactly `This is a receipt notification.`, and the `message/disposition-notification` part carries `Original-Message-ID` and `Disposition: manual-action/MDN-sent-automatically; displayed`, with no `Final-Recipient` or `Reporting-UA`. Protected inner headers carry the real `From`, contact `To`, real `Date`, `Subject: Receipt Notification`, `Auto-Submitted: auto-replied` and `Chat-Version: 1.0`; outer headers use the minimal encrypted layout and expose no `Chat-Version` or receipt-request headers. MDN encryption is always asymmetric to the contact key plus the bridge key, with a null SMTP envelope sender and no request for another MDN. If the contact has no usable encryption key, the MDN is sent to the bridge account only instead of leaking in cleartext. Incoming receipts are recorded in bridge state and shown as **Last read receipt** in GUI status; they never generate another chat message. Only an unambiguous `displayed` disposition counts as a read receipt; failed, denied, delayed or modifier-laden reports are ignored. Receipts can be turned off in **Remote controls**; plaintext receipts from non-pinned senders are still rejected by the hard gate.

A normal prompt uses OpenCode `delivery: "steer"` when the session is idle and `delivery: "queue"` when it is busy. `!queue <instruction>` and `!steer <instruction>` force queue or steer delivery regardless of the current state, preserve multiline instruction text, and return a usage error mail if the instruction is empty or a session-disabled reply when email control is off. A queued prompt gets a short acknowledgement and still produces exactly one terminal answer when it completes; busy steer also acknowledges and produces one terminal answer when the run finishes. Busy steer and queued prompts wait for OpenCode's `session.inbox.delivered` event before streamed deltas are attributed to them, so stale output from the preceding run cannot leak into another prompt's answer. `!watch` subscribes the thread to additional completion, failure, idle and decision notices so other watchers can follow the work without polling. A `!watch <session|#n>` confirmation carries the watched session marker and moves that email thread to the watched session, so replies to the confirmation continue in the watched session rather than the thread the command arrived in; `!use <session>` or `!default` switches away.

While a session is working, `session.text.delta` text is buffered. With progressive replies enabled it is sent as throttled "Working on …" emails on the same thread, and the final mail contains only the text not already mailed, so one prompt never produces a duplicate terminal answer. Only real assistant text is mailed as progress: tool, step, execution and reasoning events are tracked for diagnostics but never generate activity-only mails such as `Running tool …`, `Thinking…` or `Still working…`, and a periodic timer only flushes already-buffered text after the throttle window. Reasoning text is never mailed. With progressive replies disabled no working mail is sent; the full reply arrives in one final mail. The buffer also preserves leading output when a question ends the run before the assistant message is committed. `!peek` renders text and bounded tool activity while omitting private reasoning and empty lifecycle rows. The default progress interval is 20 seconds; it sets the minimum gap between text progress mails and is configurable with `emailProgress` / `AC_EMAIL_PROGRESS` and `emailProgressIntervalMs` / `AC_EMAIL_PROGRESS_INTERVAL_MS`.

If an SMTP send fails, the encrypted message is saved in the bridge's outbox and retried with exponential backoff (up to 15 minutes between attempts). `getStatus` reports `queuedReplies` and `nextReplyRetryAt`.

### Invite URL and manual parameters

A contact-invite URI such as this is accepted:

```text
https://i.delta.chat/#FPR&v=3&s=AUTHCODE&a=you%40example.org&n=Bot+contact
OPENPGP4FPR:FPR#v=3&s=AUTHCODE&a=you%40example.org&n=Bot+contact
```

**Fill SecureJoin fields** reads the leading fingerprint, `a=`, `n=`, `v=`, `s=`, `r=`, and `i=`/`j=` into the local form. `s=` is the auth code the bridge uses to join; the displayed URL hides it, but the saved settings keep it. Explicit pinned settings must agree with the invite. Every parameter can also be typed directly in **SecureJoin setup**, so a URL from any OpenPGP client is optional. An armored `pinnedContactKey` may be supplied as bootstrap verification material; it must match the pinned fingerprint.

## GUI settings

**Settings → Autocrypt Bridge** provides:

- **Setup guide**: a numbered **Start here** instruction, live checklist, mail-test-gated controls, cancelable SecureJoin wire progress, and the next missing step first;
- bot address, display name;
- IMAP/SMTP hostname (no `https://` or path), port, security, login, and passwords, plus **Test IMAP + SMTP**;
- **Remote type**: SecureJoin (Delta Chat) or Autocrypt; setup controls are grouped by mode;
- pinned contact, pinned fingerprint, optional pinned public key;
- optional invite URL and **Fill SecureJoin fields**;
- manual SecureJoin parameters: `s=` auth code, `n=` name, `v=` version, `r=` relays and legacy `i=`/`j=`, plus **Start SecureJoin**; **Send Autocrypt request** and reject plaintext inbound mail in Autocrypt mode (outbound replies stay encrypted when the pinned key is known);
- generated/imported OpenPGP identity and mutual-encryption preference;
- TLS verification and IMAP poll interval;
- live status via RPC events and background polling: configured/unconfigured state, remote mode, learned fingerprint, established state (key known), SecureJoin verification/status, queued reply count, quarantined inbound count and warning, open questions, unconfirmed question answers and last question warning, bound session, last read receipt, last error, **Last push message**, **Last manual interval fetch message**, and **Last response** (a roughly 64-character preview);
- **Email session**: list open projects/sessions and switch the email thread to a session by title, or choose **None** to disable the bridge; the switch is announced as a new email thread. Session-screen command and location-menu item switch to the current session, and a command-palette action disables it;
- **Remote controls**: independent gates for permission decisions, high-risk email approval, questions, session output, terminal tail, project file sending, watch subscriptions, read receipts, and progressive replies with an adjustable interval;
- **Delete mail after processing** (off by default), **Rescan inbox**, **Reset contact**, and **Save & restart**;
- **Debug**: an optional **Debug mode (local trace)** switch, **Echo self-test** and **Session self-test** loopback buttons, **Clear trace log**, live status for the last self-test, and a bounded live trace of inbound, routing, session, progress, outbound and receipt events (see [Debug mode and loopback self-test](#debug-mode-and-loopback-self-test)).

Saved passwords and private keys are hidden; leaving a password field blank keeps the saved value for the same server destination. Changing IMAP/SMTP host, port, security, user or TLS verification requires re-entering the password before testing or saving.

## Debug mode and loopback self-test

Debug mode is local-only, off by default, and never changes trust, routing, encryption or the pinned-contact gate. Enable **Debug mode (local trace)** in the GUI and click **Save & restart** (or set `AC_DEBUG=true`). While running, the bridge keeps an in-memory ring of at most 1000 trace entries covering lifecycle, IMAP connect/fetch/IDLE/poll checks, parsed and rejected inbound mail, routing decisions, remote commands, session prompts and wait completion, aggregated `session.text.delta` progress, progressive/final outbound mail, outbox retries and read receipts. Each entry records `{ seq, at, area, event, detail }`; detail is flattened and capped at about 1200 characters. Configured IMAP/SMTP passwords, SecureJoin auth codes, key passphrases, the private key and any PEM private-key block are replaced with `[redacted]` or `[redacted private key]` before an entry is stored. The ring resets when the bridge restarts; it is never written to disk.

The RPC API exposes:

- `getDebugLog({ after?, limit? })` → `{ enabled, entries, next, selfTest }`, where `after` returns entries newer than that sequence number, `limit` is capped at 500 (200 in the GUI poller), and `next` is the last allocated sequence number;
- `clearDebugLog()` → clears entries and resets the sequence;
- `runSelfTest({ mode: 'echo' | 'session', sessionID?, text? })` → starts one loopback probe and returns `{ started, mode, probeID, sessionID }`.

Both self-tests send exactly one encrypted, signed probe from the bridge account to itself. **Echo** verifies inbound IMAP delivery and outbound SMTP by mailing back an encrypted echo containing the probe text. **Session** sends the probe through the selected or bound OpenCode session (defaulting to the contact's bound session), waits for the run to finish, and mails the terminal answer back through the normal reply path. The probe headers (`X-OpenCode-Debug-Probe`, `X-OpenCode-Debug-Echo`, `X-OpenCode-Debug-Result`, `X-OpenCode-Debug-Progress`) carry a one-time random UUID nonce created by the running bridge. A probe reply is accepted only while Debug mode is on, while its exact nonce is the active self-test, from the bridge's own address in the authenticated outer `From:` header, and encrypted and signed by the bridge identity. Ordinary mail from the bridge address, and probe headers with any other sender or stale/unknown nonce, still go through the normal pinned-contact gate and are rejected. A self-test cannot be started while another is active (five-minute safety window); the GUI shows its state, round trip, output count and any error.

## Settings reference

All fields can be set in the GUI, in the `options` object, or with environment variables. GUI-saved values win.

| GUI field / option | Environment variable | Meaning | Default |
|---|---|---|---|
| Bot address / `address` | `AC_ADDRESS` | Bot's full email address | required |
| Display name / `displayName` | `AC_DISPLAY_NAME` | Sender name in replies | local part of address |
| IMAP host / `imapHost` | `AC_IMAP_HOST` | IMAP hostname; any URL scheme/path is stripped | required |
| IMAP port / `imapPort` | `AC_IMAP_PORT` | IMAP port | `993` |
| IMAP security / `imapSecurity` | `AC_IMAP_SECURITY` | `tls`, `starttls`, `plain` | `tls` |
| IMAP user / `imapUser` | `AC_IMAP_USER` | IMAP login | address |
| IMAP password / `imapPassword` | `AC_IMAP_PASSWORD` | IMAP password | required |
| IMAP mailbox / `imapMailbox` | `AC_IMAP_MAILBOX` | Mailbox to watch | `INBOX` |
| SMTP host / `smtpHost` | `AC_SMTP_HOST` | SMTP hostname; any URL scheme/path is stripped | required |
| SMTP port / `smtpPort` | `AC_SMTP_PORT` | SMTP port | `465` |
| SMTP security / `smtpSecurity` | `AC_SMTP_SECURITY` | `tls`, `starttls`, `plain` | `tls` |
| SMTP user / `smtpUser` | `AC_SMTP_USER` | SMTP login | address |
| SMTP password / `smtpPassword` | `AC_SMTP_PASSWORD` | SMTP password | required |
| Remote type / `remoteMode` | `AC_REMOTE_MODE` | `securejoin` (contact invite) or `autocrypt` (legacy) | `securejoin` |
| Pinned contact / `pinnedContact` | `AC_PINNED_CONTACT` | Invite issuer and the only address allowed to drive OpenCode | required |
| Pinned fingerprint / `pinnedFingerprint` | `AC_PINNED_FINGERPRINT` | Invite issuer's OpenPGP fingerprint | required |
| Pinned public key / `pinnedContactKey` | `AC_PINNED_CONTACT_KEY` | Optional bootstrap key; must match the fingerprint | learned during setup |
| Invite URL / `inviteUrl` | `AC_INVITE_URL` | Contact's invite; `s=` auth code kept locally, hidden in GUI | empty |
| SecureJoin auth / `secureJoinAuth` | `AC_SECURE_JOIN_AUTH` | `s=` auth code; alternative to pasting a URL | from invite |
| SecureJoin name / `secureJoinName` | `AC_SECURE_JOIN_NAME` | `n=` invite display name | from invite |
| SecureJoin version / `secureJoinVersion` | `AC_SECURE_JOIN_VERSION` | `v=`; only `3` is supported | `3` |
| SecureJoin relays / `secureJoinRelays` | `AC_SECURE_JOIN_RELAYS` | Optional `r=` relay addresses copied locally | from invite |
| Legacy invite number / `secureJoinInviteNumber` | `AC_SECURE_JOIN_INVITE_NUMBER` | Optional `i=`/`j=` copy; not used as a v3 secret | from invite |
| Reject plaintext inbound / `requireEncrypted` | `AC_REQUIRE_ENCRYPTED` | Reject plaintext inbound prompts; does not turn off outbound encryption | `false` |
| Poll interval / `pollIntervalMs` | `AC_POLL_INTERVAL_MS` | IMAP reconciliation interval | `30000` |
| Verify TLS / `verifyCertificate` | `AC_VERIFY_CERTIFICATE` | Verify IMAP/SMTP certificates | `true` |
| Generate key / `generateKey` | `AC_GENERATE_KEY` | Generate a key on first run | `true` |
| `prefer-encrypt=mutual` / `preferEncryptMutual` | `AC_PREFER_ENCRYPT_MUTUAL` | Advertise mutual encryption | `true` |
| Imported private key / `privateKeyArmored` | `AC_PRIVATE_KEY` | Armored bot private key | generated on first run |
| Key passphrase / `keyPassphrase` | `AC_KEY_PASSPHRASE` | Passphrase for imported key | none |
| Permission decisions / `emailDecisions` | `AC_EMAIL_DECISIONS` | Allow `!approve` and `!deny` for low/medium-risk requests | `true` |
| High-risk email approval / `emailHighRiskDecisions` | `AC_EMAIL_HIGH_RISK_DECISIONS` | DANGER: allow email approval of shell-like actions and out-of-project file access | `false` |
| Multiple-choice answers / `emailQuestions` | `AC_EMAIL_QUESTIONS` | Allow `!answer` to complete native question forms via Desktop IPC | `true` |
| Session output / `emailPeek` | `AC_EMAIL_PEEK` | Allow `!peek` | `true` |
| Terminal tail / `emailTail` | `AC_EMAIL_TAIL` | Allow `!tail` | `true` |
| Send project files / `emailSendFiles` | `AC_EMAIL_SEND_FILES` | Allow `!send` for files inside the session project | `true` |
| Watch subscriptions / `emailWatch` | `AC_EMAIL_WATCH` | Allow `!watch` and `!unwatch` notices | `true` |
| Read receipts / `emailReadReceipts` | `AC_EMAIL_READ_RECEIPTS` | Request RFC 8098 encrypted receipts for outbound mail and answer receipt requests | `true` |
| Progressive replies / `emailProgress` | `AC_EMAIL_PROGRESS` | Mail throttled working updates while the agent runs | `true` |
| Progress interval / `emailProgressIntervalMs` | `AC_EMAIL_PROGRESS_INTERVAL_MS` | Minimum milliseconds between progressive mails | `20000` |
| Delete after processing / `deleteAfterRead` | `AC_DELETE_AFTER_READ` | Expunge each successfully handled message from the IMAP server | `false` |
| Debug mode / `debugMode` | `AC_DEBUG` | Local-only bounded trace log and loopback self-tests; never changes trust or routing | `false` |

## Messages and attachments

- **Inbound:** supported attachments (`jpg`, `png`, `gif`, `webp`, `html`, `txt`, `md`, `pdf`) are decoded from the possibly encrypted MIME part, written under `AC_ATTACHMENT_DIR` (default `.opencode/autocrypt-attachments`), and passed to `ctx.session.prompt` as file attachments. At most 20 files per message are written, only after sender, pin, SecureJoin, dedupe and command gates pass; oversized or unsupported files are skipped with a log line.
- **Outbound:** the agent can call `autocrypt_send_file({ path, text })` to attach a file from the current project to that session's reply. Paths outside the project, files over `AC_MAX_ATTACHMENT_BYTES`, or sends while the file-sending gate or email bridge is disabled are refused. The pinned contact can request the same with `!send <project-file>` when file sending is enabled.
- **Session artifacts:** files created inside the session project (mockup `html`, screenshots `png`/`jpg`, `pdf`, `txt`/`md`) appear as `file` parts in the session context and are attached to the final reply automatically when file sending is enabled. Images no longer carry an invalid `charset` parameter, so Delta Chat and ordinary mail clients render them. Files outside the project or over `AC_MAX_ATTACHMENT_BYTES` are skipped.
- Each pinned contact gets one default OpenCode session; subjects, threading headers and `!use`/`!new` can route any thread to any open session. Inbound Message-IDs dedupe prompts.

## Development

```sh
npm test          # server flows, diagnostics, GUI helper parity and manifest checks
npm run build     # rebuild dist/index.cjs (server bundle only; GUI loads from gui/)
```

The IMAP/SMTP checkpoint logic is ported from `opencode-email-sync` (MIT); see [LICENSE](LICENSE).

## Limitations

- The Psychoscript GUI plugin API is experimental and tied to the pinned `@opencode/plugin` 2.6.3 / contract `1.21`. The GUI declares `server-write` because `Server.RpcAsync` requires it on that host; no legacy Electron `.cjs` GUI bundle is used.
- In Autocrypt mode this is Autocrypt Level 1: opportunistic encryption gated by a pinned fingerprint, not a verified-chat protocol. A plaintext Autocrypt message cannot authenticate the `From:` address, so use `AC_REQUIRE_ENCRYPTED=true` or SecureJoin mode if that matters. SecureJoin mode performs a verified handshake for the pinned contact and rejects plaintext afterwards.
- Delta Chat protocol support covers the one-to-one mail path this bridge uses: Autocrypt header syntax/placement, protected-header and hidden-header handling, minimal outer encrypted layout, `HP-Outer`, §16.2 MDNs, keyupdate refresh, and symmetric SecureJoin v3. Group/broadcast chats, reactions, pre/post large-attachment messages, delete/edit/avatar chat controls, voice/sticker metadata, webxdc and Autocrypt2's time-derived v6/ML-KEM rotating-subkey ratchet are out of scope. Static same-fingerprint refreshed or newly valid encryption subkeys work (OpenPGP.js selects the newest valid encryption subkey); Autocrypt2 ratchet keys are not supported.
- Inbound header values are flattened before they reach outbound headers, prompts or the filesystem; attachments are written with exclusive-create so pre-placed symlinks cannot redirect writes. Outer hidden headers are never trusted, and protected inner headers replace outer values.
- Encrypted messages use the Delta Chat minimal outer layout rather than repeating the real subject/recipients/thread outside encryption; ordinary mail clients that ignore `protected-headers="v1"` will display `[...]` as the subject but can still decrypt the body. The bridge itself routes encrypted inbound mail only from the authenticated protected inner headers (falling back to a hash of the signed entity for Message-ID). Plaintext Autocrypt mail still relies on unauthenticated outer headers, so use SecureJoin or `AC_REQUIRE_ENCRYPTED=true` when that matters.
- No group chats or reactions. Encrypted read receipts and silent keyupdate processing are supported.
- Multiple-choice answers use the server form API (`ctx.session.form.reply`). The GUI event fallback is only for older hosts without that API.
- High-risk email approval is an explicit opt-in. It can approve shell-like permission prompts, so leave it off unless the phone is a trusted control surface.
- Do not run the bot account simultaneously in another mail client, otherwise IMAP checkpoints can race.
