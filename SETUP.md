# MailGPG — Ravi's fork, setup runbook

Branch `pyxzl`. Rebranded to `net.pyxzl` / team `3HKD37M482`, with the fixes
README.md lists on top of upstream `b8afeba`.

Run everything from the repository root.

---

## 1. Install the dependencies

```bash
brew install gnupg pinentry-mac
```

Verify:

```bash
gpg --version | head -1
ls -l "$(brew --prefix)/bin/pinentry-mac"
```

## 2. Get the key out of 1Password

If the key is stored as a document/attachment, use the 1Password app: open the
item, download the attachment, and note where it landed. If you have the CLI
signed in, this is faster — replace the item name with yours:

```bash
op item list --categories "Secure Note,Document" | grep -i pgp
op document get "<item name>" --out-file ~/Desktop/secret.asc
```

If the key is stored as a plain text field rather than a document:

```bash
op read "op://Private/<item name>/private key" > ~/Desktop/secret.asc
```

Sanity-check that you got a private key and not a public one — the first line
must say PRIVATE:

```bash
head -1 ~/Desktop/secret.asc
```

## 3. Import it into the keyring

```bash
gpg --import ~/Desktop/secret.asc
gpg --list-secret-keys --keyid-format=long
```

Take the 40-character fingerprint from that output and mark your own key
ultimately trusted, which is what makes it usable for signing without prompts
and what makes the compose panel show it as verified:

```bash
FPR=<paste the 40-char fingerprint>
echo "${FPR}:6:" | gpg --import-ownertrust
gpg --check-trustdb
```

Then shred the transfer copy:

```bash
rm -P ~/Desktop/secret.asc
```

## 4. Make the passphrase prompt work (and stop asking)

The host app runs as a background agent with no terminal, so GPG's default
prompt cannot appear and signing fails silently without this:

```bash
mkdir -p ~/.gnupg && chmod 700 ~/.gnupg
grep -q pinentry-program ~/.gnupg/gpg-agent.conf 2>/dev/null \
  || echo "pinentry-program $(brew --prefix)/bin/pinentry-mac" >> ~/.gnupg/gpg-agent.conf
gpgconf --kill gpg-agent
```

Test it — a graphical prompt should appear:

```bash
echo test | gpg --clearsign --local-user "$FPR" | head -3
```

**Tick "Save in Keychain" in that dialog.** That is the whole "transparent and
automatic" story: the passphrase moves into your login keychain and you stop
being asked per message. Nothing in the app changes, and the private key stays
in GnuPG.

Optionally lengthen the agent's cache so it does not re-prompt during a session:

```bash
printf 'default-cache-ttl 3600\nmax-cache-ttl 28800\n' >> ~/.gnupg/gpg-agent.conf
gpgconf --kill gpg-agent
```

## 5. Build, sign and install

```bash
./build.sh
```

It picks Developer ID signing when the certificate and both Developer ID
provisioning profiles (MailGPG_DeveloperID, MailGPGExtension_DeveloperID) are
installed, and falls back to automatic Apple Development signing otherwise —
either is fine for a Mac you build on yourself. It installs to
`/Applications/MailGPG.app` and opens it once; the app registers its bundled
launch agent with `SMAppService`, launchd starts the helper, and a window says
whether that worked. If it says the helper is switched off, turn on MailGPG in
System Settings → General → Login Items. A
`~/Library/LaunchAgents/net.pyxzl.mailgpg.plist` from an older build is stopped
and removed on the way.

If Xcode complains about the app group `group.net.pyxzl.mailgpg`, that group has
to exist on your account. Easiest fix is to open `MailGPG.xcodeproj`, select
each target's Signing & Capabilities tab with your team selected, and let Xcode
register it, then re-run `./build.sh`.

## 6. Enable it in Mail

```bash
osascript -e 'quit app "Mail"'
open -a Mail
```

Then Mail → Settings → Extensions → tick **MailGPG**.

## 7. If MailGPG does not appear in the Extensions list

This is the one open upstream bug that could sink the whole plan on Tahoe.
Collect evidence before concluding anything:

```bash
# Is the host app actually running?
launchctl print gui/$UID/net.pyxzl.mailgpg | grep -E 'state|pid'

# Does the system see the Mail extension at all?
pluginkit -m -v -p com.apple.mail.plugin.MEExtension | grep -i mailgpg

# Force a re-scan
pluginkit -a /Applications/MailGPG.app/Contents/PlugIns/MailGPGExtension.appex

# What Mail says when you open the Extensions pane
log stream --predicate 'process == "Mail"' --level debug | grep -i -E 'mailgpg|extension'
```

## 8. Verify it actually works

Round-trip through GPG itself first, so you know the keyring is sound before
blaming the extension:

```bash
echo "round trip" | gpg --encrypt --armor --recipient "$FPR" | gpg --decrypt
```

Then in Mail: send yourself a signed message, and separately a signed and
encrypted one. Check the signature verifies in a second client — Thunderbird or
Proton — since interoperating with other people's clients is the entire point.

Confirm the XPC hardening took effect (the team ID must appear, and it must be
yours):

```bash
codesign -dv --verbose=4 /Applications/MailGPG.app 2>&1 | grep TeamIdentifier
```

## 9. Watch the logs while testing

```bash
log stream --predicate 'subsystem == "net.pyxzl.mailgpg"' --level debug
```

---

## What I changed, and what I deliberately did not

Commit `894213b` is the rebrand: bundle IDs, app group, Mach service, logger
subsystems, `DEVELOPMENT_TEAM`.

Commit `349cda3` is four fixes:

**XPC gate** (`MailGPG/GPGServiceListener.swift`) — the client requirement was
`identifier "..."` alone, which any ad-hoc signed binary can satisfy, making the
host app a signing and decryption oracle for any local process. Now pinned to
`anchor apple generic` and your team's leaf certificate.

**Signer selection** (`MailGPGExtension/MessageSecurityHandler.swift`) — the
From address was compared as `"Ravi <ravi@…>"` against a key's bare email, so it
never matched with a display name present and fell through to "first key in the
keyring". Now uses the existing `bareAddress` helper, and signing requires an
exact match instead of falling back.

**Keyserver defaults** (`MailGPGExtension/GPGService.swift`) — dropped
`keyserver.ubuntu.com`. SKS-lineage servers accept unverified uploads, so a
stranger can publish a key bearing your correspondent's address and have it
auto-imported and used.

**Recipient row** (`MailGPGExtension/ComposeSecurityView.swift`) — shows the key
ID and whether the key is verified, instead of a green "Key found" that looked
identical for a key you checked in person and one fetched off a keyserver two
seconds ago.

All seven findings from the review are now fixed. The remaining four:

**Status parsing** (`GPGServiceImpl.swift`) — `decrypt` tested stderr for
`[GNUPG:] DECRYPTION_OKAY` and `verify` concatenated stdout and stderr before
looking for `GOODSIG`. GPG's human-readable output echoes user ID strings,
which are chosen by whoever made the key, so a crafted UID could forge a
verdict. `gpgWithStatus()` now writes status to a private 0600 file and parses
only that. The human-readable fallback is gone.

**Signer identity** (`MessageSecurityHandler.swift`) — a valid signature from
any key rendered as signed, with no check that the signing key belongs to the
From address. A From address that is none of the signing key's live user IDs
is now reported as an invalid signature naming both addresses. GPG's status
names only the primary user ID, so the host looks the key up and passes every
address on it. Encryption status is unaffected.

**BCC disclosure** (XPC protocol, `GPGServiceImpl.swift`) — every recipient
fingerprint became a `--recipient`, and OpenPGP stamps a readable key ID per
recipient into the packet, so the To line learned who was blind-copied. BCC
addresses now go through `--hidden-recipient`.

**Protected subjects** (`GPGServiceImpl+MIME.swift`) — the Subject can now
travel inside the encrypted entity, with the outer one replaced by the `...`
placeholder the decode path already recognised. **Off by default**, with a
"Hide subject line" toggle in the compose panel: recipients whose client does
not implement protected headers see `...` and no explanation.

## Later round: performance, trust enforcement, Autocrypt

**Detection before hashing** — the content-hash cache key made every plaintext
message Mail indexed pay a full SHA-256, and the negative cache that avoided a
rescan grew without bound. Detection now runs first, so only PGP messages are
hashed or cached, and the decode cache is capped at 24 entries because it holds
decrypted plaintext.

**No more `gpg --card-status` per send** — both sign paths spawned it and used
only the exit code, for a log line. With no smartcard present it starts scdaemon
and can block for seconds. Smartcard keys still resolve when GPG needs them.

**Revoked and expired signing keys** — GPG emits `REVKEYSIG` / `EXPKEYSIG`
instead of `GOODSIG`, and neither parser knew them, so both reported the generic
"no valid signature". A revoked key now says so.

**Recipient key pinning** — the fingerprint used for each address is remembered,
and a different key for a known address blocks the send naming both key IDs.
Marking the new key verified in Manage Keys accepts and re-pins it. This is not
GnuPG's `--trust-model tofu`: in batch mode a TOFU conflict fails the encrypt
without naming a recipient, and first contact fails too unless the default
policy is loosened to the point of pointlessness.

**Autocrypt** (off by default, toggle in the compose panel) — outgoing mail
carries your public key in an `Autocrypt` header, and keys are harvested from
incoming mail whose `addr` matches the From address. The header must carry
exactly one public key (secret keys and extra keys are rejected), and only its
user ID for that address is imported. Key exchange then happens
through the correspondence rather than a keyserver you have to trust. Harvested
keys are still subject to pinning, so a later substitution is still caught.

To exercise Autocrypt, turn it on, mail yourself from an account whose key the
Mac does not hold, and watch:

```bash
log stream --predicate 'subsystem == "net.pyxzl.mailgpg"' --level debug | grep autocrypt
```

You want `header prepared` on the way out and `imported a key` on the way in. If
the outgoing header never appears, check the raw source of a sent message for an
`Autocrypt:` line — a very long unfolded header is the most likely thing for
Mail to mangle, and folding it is the first thing to try.

## A stuck call no longer stalls the viewer

Mail serializes decode requests to the extension, so one `decodedMessage` call
that never returned made every message spin, PGP or not.

**Dropped XPC replies** (`Shared/XPCReply.swift`, `MailGPGExtension/GPGService.swift`)
— NSXPC reports a failed call (the host app quit or relaunched mid-call) to the
proxy's error handler instead of the reply block, and only `ping()` handled
that. Every call now goes through `withXPCReply`, whose error handler fails the
call.

**Bounded wait** (`Shared/DecodeCache.swift`) — `decodedMessage` gives up after
60 s, room for a passphrase prompt, and Mail shows the raw message. The decode
keeps running and its result is still cached; asking again while it runs waits
for it instead of starting another gpg and another prompt.

**Header-first detection** (`Shared/RawMessage.swift`) — a multipart/signed
message quoting an armoured encrypted block went down the decrypt path, was
labelled encrypted, and its signature was never checked. When the headers say
PGP/MIME the body is no longer scanned. The header block ends at the first blank
line, CRLF or LF, searched within 256 KB: the split the host app uses too.

To see the first two, open an encrypted message not opened since Mail started
and leave the passphrase prompt up. After 60 s the raw message appears; enter
the passphrase, reopen the message, and it shows decrypted with no second
prompt. Quitting the host app while the prompt is up should show the raw
message at once.

## A verified signature is no longer an attachment

**No signature attachment** (`Shared/IncomingMessage.swift`): Mail could hang
after sending a signed message without attachments, and the message was gone
after a force quit
([mahaupt/mailgpg#20](https://github.com/mahaupt/mailgpg/issues/20)). Two of
Mail's threads wait for each other. One holds the only write connection to
Mail's database and waits for the message's attachments; the other makes the
attachment, and needs that connection to store that the message is signed. Mail
counts the PGP signature part as an attachment, so every signed message was at
risk. Once the signature is verified, Mail now gets the signed content without
that part, and `signature.asc` no longer shows on the message. A signature that
does not verify is still shown whole. The message as sent and stored is
unchanged.

This comes from the hang report and Mail's own code on macOS 27.2; the hang
itself was not reproduced. Still open: a signed or encrypted message with a real
attachment has both threads too. That is Mail's bug, and the extension could only
avoid it by not reporting signatures and encryption at all.

## The send path fails closed

**Every recipient needs a key** (`Shared/OutgoingMessage.swift`) — `encode`
refused only recipients marked as missing, loading or changed, so an address
added just before Send, with no status entry yet, went out without its key, and
with no compose state at all the message was encrypted to the sender alone or
to another window's recipients. Every To, Cc and Bcc address now needs a key the
compose window resolved, and only the window's own state counts: the
single-window fallback still decides what is offered, never whom to encrypt to.

**Encode cache** — keyed on the message UUID alone, so after a failed send an
edit, a new recipient or toggling encryption still sent the old ciphertext. The
key now includes the flags, the addresses, the fingerprints and a hash of the
message without `Date`, `Message-Id` and `X-Apple-*`. A Send runs gpg twice,
deliberately: Mail's first `encode` call has an empty text/plain part, the
second (the one that goes out) the full text, so the first result must not be
reused (checked 2026-11-15, MGP-26).

**Nothing to encode** — with no message data and signing or encryption on,
`encode` returned neither a message nor an error, and Mail presumably sent the
plaintext. It now returns an error.

Checked in Mail 16.0 on 2026-11-15: a Cc typed and sent at once went out
encrypted to it too; its key resolved before `encode`, so "Still looking up
keys" did not appear. Send Later encodes when you press Schedule, while the
window and its state still exist, and the queued copy is already ciphertext:
it went out encrypted to everyone, with no second `encode` at delivery.

## Known gap: a failed decryption explains nothing

When decryption fails — you do not hold the key, the ciphertext is damaged —
`decodedMessage` returns nil and Mail renders the raw MIME. The user sees an
armoured block and no explanation.

`SecurityStatus.decryptionFailed` exists for exactly this and is never
produced. The reason is a comment left by the original author: returning an
`MEDecodedMessage` carrying the original encrypted data makes Mail's indexer
loop and trip a KVO re-entrancy crash. Given that Mail has already crashed once
during this work, that is not a claim worth testing casually.

A safer route probably exists — returning decoded data that is a short
explanation rather than the original ciphertext, so the indexer sees something
new — but it needs deliberate testing against a mailbox you do not mind
breaking, not a live one.

## A MailKit limit worth knowing

`MEMessageActionHandler` — the hook that sees plaintext mail — is invoked only
for messages delivered to the **Inbox**, only at download time, and never
retroactively. Mail that this same Mail instance sent, that the server files
into another mailbox, or that arrived before the extension was installed is
never offered to it. Two developers report the same on Apple's forums, and it
matches what the logs here show: for self-addressed mail Mail does not even ask
for the handler.

This bounds Autocrypt harvesting, which is fine — keys from mail people send you
is exactly the intended scope. It also killed an attempt to tint PGP mail in the
message list: the colouring worked only through this hook, so it could never
have coloured a Sent copy or anything already downloaded. The feature was
removed rather than shipped as something that appears broken.

It also means testing anything on this path requires a message from outside —
sending to yourself from the same Mail instance produces no Inbox delivery and
no handler call.

## When PGP is offered at all

Signing and encryption used to be offered on every message the moment the host
app was running. That is how a signed message reaches someone whose client
renders it as a cryptic attachment, and how mail gets encrypted to a key its
owner abandoned years ago.

An extension cannot turn the padlock on — `MEOutgoingMessageEncodingStatus`
reports capability and `composeContext.shouldEncrypt` is read-only — but it can
withhold the option. With **Only offer PGP to known correspondents** ticked in
the compose panel, signing is offered only to addresses with evidence of PGP
use, and encryption only when they also have a usable key. The policy is off by
default: tick the toggle to turn it on.

Evidence: mail they sent carrying PGP or an Autocrypt header, a key they publish
through Web Key Directory, mail you successfully encrypted to them before, or a
key you verified yourself in Manage Keys. A key on a keyserver is not evidence:
anyone can upload one, and a forgotten ten-year-old key looks exactly like a
live one.

To start with someone who has never written to you, verify their key in Manage
Keys.

Worth an experiment once this is running: address a message to someone with
evidence and a key, and see whether Mail enables the sign and encrypt buttons on
its own. It does exactly that for S/MIME when a certificate is available. If it
behaves the same way for MailKit extensions, this policy delivers automatic
encryption for the people it should apply to, without the extension ever
choosing it.

## Testing the four

Signer mismatch is the one worth exercising deliberately, since it changes what
you see on legitimate mail if an address is missing from a key. Send yourself a
signed message from each account and confirm all of them verify, including one
whose address is a secondary user ID on its key: the check accepts any live
user ID, not only the primary one. If one reports an invalid signature, look at
`gpg --list-keys <fpr>`: the From address is either not on the key at all or
its user ID is revoked or expired. Only in the first case is `adduid` (via
`gpg --edit-key <fpr>`) the fix; don't revert the check.

For BCC, send an encrypted message to one address with another in BCC, then
inspect the packet from the recipient's side:

```bash
gpg --list-packets < message.asc | grep -A1 "pubkey enc packet"
```

The blind recipient should appear as keyid `0000000000000000`.

For protected subjects, turn the toggle on, send to yourself, and confirm the
outer subject reads `...` in the raw source while Mail displays the real one in
a banner.
