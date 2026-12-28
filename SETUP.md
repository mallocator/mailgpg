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

With the 1Password CLI signed in, pipe the key straight into gpg, so that no copy
of it lands on disk. Find the item, then look at what it holds without importing
it; replace the item name with yours:

```bash
op item list --categories "Secure Note,Document" | grep -i pgp
op document get "<item name>" | gpg --show-keys
```

If the key is stored as a plain text field rather than a document:

```bash
op read "op://Private/<item name>/private key" | gpg --show-keys
```

The key's line must start with `sec` (`sec#` is fine here). `pub` means you got
the public key only.

Without the CLI, open the item in the 1Password app, download the attachment and
check the file the same way:

```bash
gpg --show-keys ~/Downloads/<file>
```

## 3. Import it into the keyring

Run the line that matches section 2. gpg asks for the key's passphrase; without
`GPG_TTY` it cannot ask while it reads from a pipe, and the import fails with
"Inappropriate ioctl for device".

```bash
export GPG_TTY=$(tty)
op document get "<item name>" | gpg --import                      # a document
op read "op://Private/<item name>/private key" | gpg --import     # a text field
gpg --import ~/Downloads/<file>                                   # a downloaded file
```

Then list it:

```bash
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

If you downloaded a file, delete it now:

```bash
rm ~/Downloads/<file>
```

Deleting is not wiping: the data can stay on the disk until it is overwritten,
and iCloud, Time Machine or a snapshot may hold a copy. macOS has no command that
reliably wipes a single file on an SSD. The key's passphrase and FileVault are
what protect what is left.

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
subsystems, `DEVELOPMENT_TEAM`. The rest, by subject:

**XPC gate** (`MailGPG/GPGServiceListener.swift`) — only the extension signed by
your team may call the host app: the requirement names the bundle identifier,
`anchor apple generic` and the team in the leaf certificate. An identifier
alone, which any ad-hoc signed binary can claim, would make the host app a
signing and decryption oracle for any local process.

**Signer selection** (`Shared/OutgoingMessage.swift`) — signing needs a key that
carries the bare From address. There is no fallback to another key in the
keyring.

**Keyserver defaults** (`MailGPGExtension/GPGService.swift`) — only servers that
verify an address before serving a key for it. `keyserver.ubuntu.com` and other
SKS-lineage servers are left out: they accept unverified uploads, so a stranger
can publish a key bearing your correspondent's address and have it
auto-imported and used.

**Weekly key check** (`MailGPG/GPGServiceImpl+KeyUpdate.swift`, started by
`KeyUpdateSchedule.swift`) — asks for revocations and replacements of the keys
you encrypt to; README.md says what is sent to whom. keys.openpgp.org strips the
user IDs of every revoked key and gpg imports no key without one
([T4393](https://dev.gnupg.org/T4393), declined), so the check cuts the
revocation signature out of such an answer and imports it alone; gpg takes it
only if the key itself made it.

**Recipient row** (`MailGPGExtension/ComposeSecurityView.swift`) — shows the key
ID and whether the key is verified, so a key you checked in person does not look
like one fetched off a keyserver two seconds ago.

**Status parsing** (`MailGPG/GPGServiceImpl.swift`) — `gpgWithStatus()` has GPG
write its status to a private 0600 file, and only that is parsed for a verdict.
GPG's human-readable output echoes user ID strings, which are chosen by whoever
made the key, so a crafted UID there could forge one.

**Signer identity** (`Shared/IncomingMessage.swift`) — a From address that is
none of the signing key's live user IDs is reported as an invalid signature
naming both addresses. GPG's status names only the primary user ID, so the host
looks the key up and passes every address on it. Encryption status is
unaffected.

**BCC disclosure** (XPC protocol, `MailGPG/GPGServiceImpl.swift`) — BCC addresses
go through `--hidden-recipient`. OpenPGP stamps a readable key ID per plain
`--recipient` into the packet, which would tell the To line who was
blind-copied. `encrypt-to`, `hidden-encrypt-to` and `encrypt-to-default-key` in
`gpg.conf` are overridden: they could name a blind recipient, add another one or
stop every send over a missing key. So is `textmode`, which rewrote line endings.

**Protected subjects** (`MailGPG/GPGServiceImpl+MIME.swift`) — the Subject can
travel inside the encrypted entity, with the outer one replaced by the `...`
placeholder. A received mail with `...` or `[...]` (RFC 9788, Delta Chat) outside
shows its real subject in a banner. **Off by default**, with a "Hide subject
line" toggle in the compose panel: recipients whose client does not implement
protected headers see `...` and no explanation.

## Performance, trust enforcement, Autocrypt

**Detection before hashing** — only PGP messages are hashed or cached, so
plaintext mail that Mail indexes costs almost nothing. The decode cache is
capped at 24 entries because it holds decrypted plaintext.

**No `gpg --card-status` per send** — with no smartcard present it starts
scdaemon and can block for seconds. Smartcard keys resolve when GPG needs them.

**Revoked and expired signing keys** — GPG emits `REVKEYSIG` / `EXPKEYSIG`
instead of `GOODSIG`; the message says which, rather than "no valid signature".

**Recipient key pinning** (`Shared/CorrespondentStore.swift`) — the fingerprint
used for each address is remembered, and a different key for a known address
blocks the send naming both key IDs. Marking the new key verified in Manage Keys
accepts and re-pins it. This is not GnuPG's `--trust-model tofu`: in batch mode
a TOFU conflict fails the encrypt without naming a recipient, and first contact
fails too unless the default policy is loosened to the point of pointlessness.

**Autocrypt** (off by default, toggle in the compose panel) — outgoing mail
carries your public key in an `Autocrypt` header, with only the user ID for the
From address. It is built when the compose window opens and left out if you
switch the From address after that. Keys are harvested from incoming mail whose
`addr` matches the From address; a mail with several such headers is ignored.
The header must carry exactly one public key (secret keys and extra keys are
rejected), and only its user ID for that address is imported. Key exchange then
happens through the correspondence rather than a keyserver you have to trust. Harvested keys are still subject to pinning, so a
later substitution is still caught.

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
60 s, room for a passphrase prompt; an encrypted message then says that GnuPG
has not finished ("A failed decryption says why" below). The decode keeps
running and its result is still cached; asking again while it runs waits
for it instead of starting another gpg and another prompt.

**Other mail during a prompt** (`answer` in `MailGPG/GPGServiceImpl.swift`):
an open passphrase prompt held up every further call to the host app. Decrypting
and signing now run beside the connection, first without a prompt
(`--pinentry-mode error`), so mail that needs no passphrase opens at once, and
signed mail is checked. What needs a passphrase waits its turn: one prompt at a
time, and mail for the same key then opens with the passphrase you just entered.
A prompt has no time limit. While one is open, gpg-agent takes up to 60 s to
refuse each further mail that needs a passphrase. Six calls run at once, so only
if six such mails come within a minute does other encrypted mail wait too.

**Key changes** (`changeKeys` in `MailGPGExtension/GPGService.swift`) — fetching,
importing, verifying, trusting or deleting a key empties the decode cache, so the
next look at a message checks its signature against the new keys. A decode
running at that moment is not stored. An Autocrypt import and a recipient
lookup empty it only when they added or updated a key. The weekly key check
doesn't: the extension never hears of it.

**Header-first detection** (`Shared/RawMessage.swift`) — a multipart/signed
message quoting an armoured encrypted block went down the decrypt path, was
labelled encrypted, and its signature was never checked. When the headers say
PGP/MIME the body is no longer scanned. The header block ends at the first blank
line, CRLF or LF, searched within 256 KB: the split the host app uses too.

To see the first two, open an encrypted message not opened since Mail started
and leave the passphrase prompt up. After 60 s it says that GnuPG has not
finished, and other PGP mail that needs no passphrase opens. Enter the
passphrase, reopen the message, and it shows decrypted with no second prompt.
Stopping the helper while the prompt is up should show at once that it is not
running.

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

## A signature that could not be checked is not invalid

**Signature Not Checked** (`MailGPG/GPGServiceImpl+Parsing.swift`,
`MailGPGExtension/MessageSecurityHandler.swift`): signed mail read "Invalid
Signature" when GnuPG was missing, rejected its `gpg.conf` or stopped before it
judged the signature, and the result was cached. The details now say "Signature
Not Checked" with the reason, also when the helper isn't running. The message
shows as it is, or decrypted when the signature was inside encryption. This
result is never cached: once GnuPG works, opening the message again checks it.
Bad, expired and revoked signatures, unknown keys and damaged signature data
are reported as before.

A signature of a kind GnuPG can't check, e.g. made with MD5, reads "Signature
Not Checked" too, with GnuPG's reason. Encrypted mail with one used to look
unsigned. It stays marked as encrypted, and keeps an inline-PGP attachment only
when that has a signature from the same key ID with the same problem. When
another signature on the message is good, that one counts. This result is cached,
as another try gives the same.

To see the first case, add a line `no-such-option` to `~/.gnupg/gpg.conf`, open
a signed message not opened since Mail started, then remove the line and open the
message again. Not tried in Mail; the tests cover it with real gpg and
a stand-in for the helper.

## A failed signature doesn't hide the encryption

Encrypted mail whose embedded signature is bad, expired or revoked, or whose
signer key is missing, stays marked as encrypted in Mail: the status keeps that
GnuPG decrypted it. Signed mail that was never encrypted is not marked.

To see it, open an encrypted and signed message whose signer's key is revoked in
your keyring: Mail still marks it as encrypted. Not tried in Mail; the tests
cover a revoked and a missing key with real gpg.

## A GnuPG that can't start is not an empty keyring

**GnuPG's reason instead of "no key"** (`listKeys` and `resolveKey` in
`MailGPG/GPGServiceImpl+KeyManagement.swift`): with a typo in `gpg.conf`, a
damaged trust database or an unreadable keyring, the key lists came back empty,
and every recipient seemed to have no key. The key lists, the compose panel and
the send's error now show GnuPG's reason. A recipient reads "Lookup failed", and
nothing is looked up online while the keyring can't be read. Keys that gpg does
list are kept when it also reports an error, such as for a second keyring it
can't open. Tested with real `gpg`, not tried in Mail; to see it, add a line
`no-such-option` to `~/.gnupg/gpg.conf` and open a compose window.

**A slow keyserver doesn't hold up your mail** (`networkLookups` in
`MailGPG/GPGServiceImpl+KeyManagement.swift`): the helper answered nothing else
while it looked up a key online, so opening an encrypted message waited for the
keyserver. Lookups now run beside the other calls. The mail domain and each
keyserver get 10 seconds, a whole lookup 30; a recipient whose servers don't
answer reads as having no key, and "Fetch Key" says that a keyserver could not
be reached. Tested with a local keyserver that never answers, not tried in Mail.

**A missing GnuPG is not a stopped helper** (`HelperAvailability` in
`Shared/GPGServiceConnection.swift`): the compose panel and Mail's sign and
encrypt buttons say that GnuPG was not found and how to install it. The buttons
come back at the next change to the message once it is installed, and the panel
when it is opened again. Tested with a stand-in for the helper, not in Mail.

## The send path fails closed

**Every recipient needs a key** (`Shared/OutgoingMessage.swift`) — `encode`
refused only recipients marked as missing, loading or changed, so an address
added just before Send, with no status entry yet, went out without its key, and
with no compose state at all the message was encrypted to the sender alone or
to another window's recipients. Every To, Cc and Bcc address now needs a key the
compose window resolved, and only the window's own state counts: what is
offered goes by address (see "When PGP is offered at all"), never whom to
encrypt to.

**Encode cache** — keyed on the message UUID alone, so after a failed send an
edit, a new recipient or toggling encryption still sent the old ciphertext. The
key now includes the key that signs, whether to encrypt, "Hide subject line" (for
encrypted mail), the addresses, the fingerprints encrypted to (the Sent copy's own
key among them) and a hash of the message without `Date`, `Message-Id` and
`X-Apple-*`. So each `encode` call lists the secret keys first. A Send runs gpg twice,
deliberately: Mail's first `encode` call has an empty text/plain part, the
second (the one that goes out) the full text, so the first result must not be
reused (checked 2026-11-15, MGP-26). It keeps the newest 8 results: Mail doesn't
report every closed compose window, so clearing it with the last one isn't enough.

**Nothing to encode** — with no message data and signing or encryption on,
`encode` returned neither a message nor an error, and Mail presumably sent the
plaintext. It now returns an error.

**A key that can't sign is never chosen** (`signingKey` in
`Shared/OutgoingMessage.swift`): a key whose signing subkey expired lists as
valid, but gpg refuses to sign with it. Another key for the address signs
instead, also when the first is the preferred one. With none left, the compose
panel and the send's error say why. The Autocrypt header names the key that
signs; the Sent copy can still use a key that only encrypts. Tested with real
`gpg`, not tried in Mail.

**A key that can't decrypt here is never your own copy's key** (`sentCopyKey`, same
file): gpg encrypts to its newest encryption subkey, also when the secret half is
not on this Mac. Sent copies and drafts then use another of your keys; with none,
the send or save stops and says why. Tested with real `gpg`, not tried in Mail.

**A failed send says why** (`sendFailure` in `MailGPG/GPGServiceImpl+Parsing.swift`):
a cancelled prompt, a wrong passphrase, a missing pinentry, a recipient key
gpg can't use (named), an own key it can't use, or a rejected `gpg.conf`. The
reason comes from gpg's status lines, the same in every language; any other
failure shows gpg's error code and its own words. Tested with real `gpg`, not
tried in Mail.

Checked in Mail 16.0 on 2026-11-15: a Cc typed and sent at once went out
encrypted to it too; its key resolved before `encode`, so "Still looking up
keys" did not appear. Send Later encodes when you press Schedule, while the
window and its state still exist, and the queued copy is already ciphertext:
it went out encrypted to everyone, with no second `encode` at delivery.

## A failed decryption says why

**Reason in place of the block** (`Shared/IncomingMessage.swift`,
`MailGPG/GPGServiceImpl+Parsing.swift`): an encrypted message that cannot be
decrypted shows "MailGPG could not decrypt this message." and the reason: no
secret key (with the key IDs it was encrypted for), damaged data, a cancelled
prompt, a wrong passphrase or message password (`gpg -c`), a key GnuPG could not use, a message that unpacks to
over 256 MB with its attachments (`GPGServiceImpl.decryptedSizeLimit`), GnuPG
still running after 60 s, GnuPG not found, or the helper not running. Mail that was
encrypted first and then signed on the outside shows it too, whatever its
signature says. The stored message is unchanged. The reason is never cached, so
opening the message again tries again. Mail asks for a message about twice per
opening, so a prompt you cancel comes up a second time.

Mail gets the explanation, never the original ciphertext: the original author
noted that returning that made Mail's indexer loop and crash. PGP/MIME that
Exchange turned into `multipart/mixed`, and mail with the block as both text and
HTML, get the reason too. A message with readable text or another attachment
beside the block is left as it is, so the reason hides nothing.

**Mail's line endings** (`RawMessage.replacingBody`): Mail passes a message as
it stores it, with LF, and shows a decoded one with CRLF as empty. A message
built for Mail keeps the line endings it came with; before, a message with a
verified signature showed no text.

Checked in Mail on macOS 27.2.1 in a VM on 2026-12-21: no key, damaged and cut
off data, a cancelled and a slow prompt with the retry after each, the helper
stopped, signed mail alone and inside encryption, restarts, Mailbox → Rebuild,
and a new index (`Envelope Index` moved away). No loop, no crash, the stored
messages byte for byte the same. A wrong passphrase, a message password, an unusable key, a
message over the size limit and GnuPG not found were not tried in Mail.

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

It goes by the recipients' addresses and the last finished key lookup for each,
not by the compose window: Mail doesn't name the window when it asks, and does
not report every window it closes. So it applies in every window, and both are
offered only until an address's first lookup ends.

Evidence: mail they sent carrying PGP or an Autocrypt header, a key they publish
through Web Key Directory, mail you successfully encrypted to them before, or a
key you verified yourself in Manage Keys. A key on a keyserver is not evidence:
anyone can upload one, and a forgotten ten-year-old key looks exactly like a
live one.

To start with someone who has never written to you, verify their key in Manage
Keys.

Mail never switches encryption on because a recipient has a key. Both buttons
start as you last left them, whoever the message is for: signing on and
encryption off until you change them. Mail saves a change at once, even when
the message is then discarded, and keeps it across a restart. So encryption
comes on by itself for people whose key you have once you turn it on in any
message and leave it on. The policy above then decides who it applies to:

| Recipients | Policy off: sign | Policy off: encrypt | Policy on: sign | Policy on: encrypt |
| --- | --- | --- | --- | --- |
| Evidence and a key | as last left | as last left | as last left | as last left |
| Key, no evidence | as last left | as last left | off, greyed out | off, greyed out |
| No key, no evidence | as last left | as last left | off, greyed out | off, greyed out |
| One with evidence and a key, one without either | as last left | as last left | off, greyed out | off, greyed out |

A greyed-out button keeps its saved position: the next message to someone with
evidence and a key starts with encryption on again. With the policy off,
encryption also stays on for people without a key, and the send is refused.

One limit of the policy: the buttons grey out late. While the key lookup runs,
both are offered, and Mail asks again only after a later change to the message.
That took about 10 seconds with encryption off, and 30 to 60 seconds and a
second edit with it on, because the lookup then also goes online.

Measured on macOS 27.2.1 in a VM, with test keys, a local mail server and the
buttons read through accessibility.

## Testing signers, BCC and protected subjects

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
