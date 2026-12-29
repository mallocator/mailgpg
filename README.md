# MailGPG

OpenPGP for Apple Mail on macOS. Sign, encrypt, decrypt and verify mail using
the GnuPG keyring you already have — no subscription, no support plan.

This is a fork of [mahaupt/mailgpg](https://github.com/mahaupt/mailgpg) with a
set of security and correctness fixes on top. [What's different](#whats-different-in-this-fork)
lists them.

---

## Requirements

| | |
|---|---|
| macOS | 14 Sonoma or later (developed and used on macOS 27) |
| Mail | Apple Mail — this is a MailKit extension, so it works nowhere else |
| GnuPG | `brew install gnupg` |
| pinentry-mac | `brew install pinentry-mac` — required, see [Passphrases](#passphrases) |

Apple Mail on iOS has no MailKit extension support, so this is macOS only.

## Install

There are no prebuilt releases or Homebrew cask: build it yourself. That needs
Xcode and an Apple Developer account; [SETUP.md](SETUP.md) walks through it, and
`./build.sh` builds, signs and installs `/Applications/MailGPG.app`.

```bash
./build.sh
```

It opens the app at the end, which starts the background helper and registers
it as a login item. If macOS asks, allow it in System Settings → General →
Login Items.

Then enable it: **Mail → Settings → Extensions → MailGPG**. Quit Mail first if
it was already running, or it won't see the newly installed extension.

To uninstall, stop the helper and delete the app. A MailGPG entry can stay
under Login Items until macOS notices the app is gone; with the app deleted it
starts nothing. Your GnuPG keyring stays.

```bash
launchctl bootout gui/$(id -u)/net.pyxzl.mailgpg
rm -rf /Applications/MailGPG.app
```

## Getting your key in

MailGPG reads whatever is in your GnuPG keyring, so any key GnuPG can see will
work. If you already use `gpg` on this Mac, you're done.

Coming from a phone: OpenKeychain's **Backup** produces an encrypted
`.sec.pgp` that `gpg --import` cannot read directly — decrypt it first with the
32-character backup code, or use the per-key export, which gives a plain `.asc`.

```bash
export GPG_TTY=$(tty)                        # lets gpg ask for the passphrase when it reads from a pipe
gpg --import secret.asc                      # or: gpg --decrypt backup.sec.pgp | gpg --import
gpg --list-secret-keys --keyid-format=long   # note the 40-char fingerprint

FPR=<paste the fingerprint>
echo "${FPR}:6:" | gpg --import-ownertrust    # your own key is ultimately trusted
gpg --check-trustdb
```

Creating a key from scratch: [GitHub's guide](https://docs.github.com/en/authentication/managing-commit-signature-verification/generating-a-new-gpg-key)
covers it well.

### Passphrases

The helper runs in the background with no terminal, so GnuPG's default
text-mode passphrase prompt can never appear — signing and decryption fail
silently without a graphical one. Set it once:

```bash
echo "pinentry-program $(brew --prefix)/bin/pinentry-mac" >> ~/.gnupg/gpg-agent.conf
gpgconf --kill gpg-agent
```

The compose panel's **Diagnostics** screen detects a missing or wrong setting
and offers a one-click fix if you'd rather not edit the file.

Then sign something once to trigger the prompt, and **tick "Save in Keychain"**
in the dialog. Your passphrase moves into the login keychain and you stop being
asked per message — which is the difference between this being pleasant and
being tedious. With two keys, do it once per key.

```bash
echo test | gpg --clearsign --local-user "$FPR" | head -3
```

## When PGP is offered

Mail starts the sign and encrypt buttons as you last left them, whoever the
message is for: turn encryption on once and it stays on. MailKit gives an
extension no way to set those toggles directly, so what it can do is decline to
offer them — and that is how this fork keeps signed mail away from people whose
client would show it as a cryptic attachment.

With **Only offer PGP to known correspondents** ticked in the compose panel,
signing and encryption are offered only to addresses with **evidence of PGP
use**:

- they sent you mail carrying PGP, or an Autocrypt header while **Attach my key
  (Autocrypt)** is on
- they publish a key through Web Key Directory
- you have successfully encrypted to them before
- you verified their key yourself in Manage Keys

A key sitting on a keyserver is deliberately *not* evidence. Anyone can upload
one, nothing ever expires off, and a key its owner abandoned a decade ago looks
identical to one in daily use.

Encryption additionally needs a usable key for every recipient. To start
writing to someone who has never written to you, verify their key in **Manage
Keys**.

The policy is off by default: it withholds a working feature on a guess about
someone else's mail client, and when it guesses wrong the extension looks
broken.

## Adding a key someone sent you

Open the compose panel, **Manage Keys**, **All Public Keys**, and choose
**Import Key** at the bottom:

- **From Clipboard:** copy the whole key block first, or the key's file in Finder.
- **From File…:** text (`.asc`) and binary (`.gpg`, `.pgp`) keys both work. If
  the panel closes while you choose, open it again: the key is waiting there.

MailGPG shows the key's name, every address, fingerprint and expiry, and adds it
only when you click **Import Key**. It warns when you already have a different
key for one of the addresses. A key you already have is updated. Importing marks
nothing as verified and doesn't change which key is accepted for an address:
compare the fingerprint with the person, then verify the key in the list.

A secret key is refused, and so is more than one key at a time; import your own
key with `gpg` as in the setup above.

## Drafts

Mail saves a message while you write it, usually on the mail server. With
encryption on, MailGPG encrypts that copy, attachments included, to your own key
only; with encryption off it is saved as Mail writes it. The mail you send is
encrypted afresh to every recipient.

Drafts and Sent copies go only to a key of yours that can open them on this Mac: the
secret half of its encryption subkey must be here or on a smartcard. With no such
key, MailGPG saves no encrypted draft, sends no encrypted mail and says why.

- **Readable in a draft:** sender, recipients and subject, also with "Hide subject
  line" on: Mail reopens a draft with the visible subject and would lose the
  hidden one.
- **Turn encryption on before you write.** What Mail saved before stays readable
  on the server until it replaces or deletes that copy.
- **Check the lock when you reopen a draft.** Mail does not store the button with
  the draft; it stands as you last left it. The draft itself stays encrypted
  either way, the sent mail follows the button.
- **Sending an encrypted draft with the lock off** brings up a warning first, also
  after Mail was restarted. Cancel and turn on the lock to send it encrypted. To send
  it readable on purpose, choose **Send Anyway** in the warning; if Mail doesn't offer
  that, copy the text into a new message and send it with the lock off. MailGPG
  recognizes the last 2,000 draft identifiers it saw on this Mac.
- **Other devices** need your key to read the draft.
- **If encryption fails**, the draft is not saved, the text stays in the window and
  Mail shows why, at the latest when you close the window. Don't close a window
  while gpg hangs: Mail closes it before it knows that saving failed.

To keep drafts off the server altogether, choose Mail → Settings → Accounts →
Mailbox Behaviors → Drafts Mailbox → On My Mac
([Apple](https://support.apple.com/guide/mail/cpmlprefacctmbox/mac)).

## Revoked and replaced keys

Once a week the helper checks the keys of the people you have encrypted mail
to, because GnuPG asks nobody by itself and would go on using a key its owner
has withdrawn. For each of these addresses it asks:

- the address's own mail domain (Web Key Directory), by address
- every keyserver in your settings, by the key's fingerprint, not the address

So the domain and those keyservers learn, once a week, that somebody at your IP
address holds these keys. The requests go through GnuPG's own network service
(`dirmngr`) and follow its proxy and Tor settings. Nobody is asked about people
you never encrypted to. The check runs while the Mac is online; a server that is
down is asked again the next week.

What it finds:

- **Revoked key:** the compose panel shows "key revoked" and an encrypted send
  stops. Ask the person for a new key. If a new key for the address turns up in
  the lookup, the panel shows "key changed" instead. keys.openpgp.org sends a
  revoked key without its user IDs, and GnuPG drops such a key
  ([T4393](https://dev.gnupg.org/T4393)), so the check imports the revocation
  signature alone, which GnuPG takes only if it checks out against the key you
  have.
- **The mail domain publishes a different key:** the panel shows "key changed"
  and the send stops. Confirm the new fingerprint with the person, then mark
  the key verified in **Manage Keys** to accept it. To keep using the old key,
  delete the new one there.

It never accepts a new key by itself.

Writing to someone whose key has expired, or can no longer encrypt, also asks
their mail domain and your keyservers, by address, whether they published a
renewed one. A usable key is never looked up this way.

To stop all keyserver requests, remove every server under **Keyservers** in the
compose panel; the list stays empty until you add one or choose **Reset to
Defaults**. The recipient's mail domain is still asked.

## Options

All three live in the compose panel and are off, or conservative, by default.

**Only offer PGP to known correspondents** — the policy above. Off by default.

**Attach my key (Autocrypt)** — adds your public key to outgoing mail as an
`Autocrypt` header, naming only the address you send from, and harvests
correspondents' keys from mail they send you, so key exchange happens through
the correspondence rather than a keyserver you have to trust. Interoperates with
Thunderbird, K-9 and Delta Chat.

**Hide subject line** — moves the Subject inside the encrypted part, leaving
`...` visible. Off by default: recipients whose client doesn't implement
protected headers see the placeholder and no explanation.

## Troubleshooting

**MailGPG isn't in Mail's extension list.** Quit Mail completely and reopen it.
If it still doesn't appear:

```bash
launchctl print gui/$UID/net.pyxzl.mailgpg | grep -E 'state|pid'
pluginkit -m -v -p com.apple.mail.plugin.MEExtension | grep -i mailgpg
```

**Mail crashes when you open a compose window.** A bug in Mail 16.0 on macOS 27
([upstream #17](https://github.com/mahaupt/mailgpg/issues/17)): Mail inserts an
extension's button at its position in the default toolbar, even when you
customized yours, and crashes when fewer than four other items (spaces count)
are left. MailGPG can't prevent it. Turn MailGPG off in Mail → Settings →
Extensions, open a compose window, choose View → Customize Toolbar and drag the
default set back (or keep at least four items besides MailGPG), then turn
MailGPG on again.

**Signing or decryption does nothing.** Almost always pinentry. Check
Diagnostics in the compose panel.

**A reopened draft shows `encrypted.asc` instead of its text.** Mail stops asking
MailGPG to decrypt when the extension was restarted while Mail was running, for
example by an update. Close the draft without editing it, then quit and reopen
Mail.

**A mail with `-----BEGIN PGP SIGNED MESSAGE-----` in its text shows no signature
status.** MailGPG never checks a signature written this way, so a forged one goes
unnoticed too. To check it by hand, copy everything from that line through
`-----END PGP SIGNATURE-----` and run this; `Good signature` must name the sender,
and covers only the text inside the block:

```bash
pbpaste | gpg --verify
```

**"No usable secret key for <address>."** Deliberate — the key that signs must
carry the From address as a user ID, rather than the extension silently signing
with whatever key came first. The compose panel says "Signing unavailable" and why
before you send. Add the address:

```bash
gpg --edit-key <fingerprint>
# adduid → enter name and address → save
```

If a key for that address exists but is expired, revoked or without a usable
signing subkey, the message usually says that instead.

**"The public key for these recipients is not the one used before."** The key
for that address changed since you last wrote to them. That is what key
substitution looks like, so confirm the new fingerprint with the person through
another channel, then mark it verified in Manage Keys to accept it. MailGPG looks
at the keys in your keyring again at every send, so you can then send the same
message.

**"The keys of these recipients were revoked."** The person withdrew the key, for
example because it was lost or stolen. Ask for a new one, or turn off encryption
for this mail.

**Watching what it's doing:**

```bash
log stream --predicate 'subsystem == "net.pyxzl.mailgpg"' --level debug
```

## What's different in this fork

Security fixes: the XPC gate is pinned to the signing team and checked by XPC on
every message rather than once by PID, so a local process can no longer claim
the extension's bundle identifier and use the helper as a signing and decryption
oracle; opening a mail signed by an unknown key no longer looks the key up,
which told the sender's domain or a keyserver when and from where it was read:
the details sheet has a Fetch Key button instead; GPG status is parsed from a private file rather
than stderr, which carries attacker-chosen user IDs; recipient keys are pinned
on first use so a substituted key stops the send; a recipient's key must carry
their exact address, where gpg's own lookup also returns
`Mallory <notbob@example.com>` for bob@example.com; signatures whose key doesn't
carry the From address are reported as invalid; revoked and expired signing
keys say so instead of reading as "no signature"; a key disabled in gpg is not
used for a recipient; BCC recipients are encrypted
to as hidden recipients rather than being disclosed to everyone, also when
`encrypt-to` in `gpg.conf` names one.

Correctness fixes: the decode cache is keyed on message content rather than on
headers two messages can share — which made Mail render one message's plaintext
in place of another's; the signing key is chosen by the From address and, where
several keys carry it, the newest that can still sign; a signed message that quotes an encrypted
block is verified instead of being taken for encrypted; a signature inside an
encrypted message (as mutt and KMail send it) is verified, and an encrypted
message inside a signature is decrypted; inline-PGP mail keeps its attachments
that were encrypted and signed like its text, also under a non-ASCII name, and
its text is read in the charset the sender named; mail from gpg4o and Exchange
gateways, whose armour is base64-encoded, is decrypted, also PGP/MIME that
Exchange turned into `multipart/mixed` or whose two parts are swapped;
so is mail whose HTML text is only the encrypted block, in any transfer encoding; unencrypted text around an encrypted
block, or in another part of the mail such as a mailing list's footer, is left
out of the decrypted mail, where it would look encrypted too: a banner says so,
and View > Message > Raw Source has the text; readable mail with an
encrypted attachment or a forwarded encrypted mail is shown as it is, with the
attachment still encrypted, instead of only the decrypted attachment; a file
sent as binary inside an encrypted mail opens unchanged; an
encrypted message that cannot be decrypted says why instead of showing the raw
block; a PGP message that is signed but not encrypted shows its text also when
the signer's key is missing; a small message that unpacks to over 256 MB ends in an error instead of
filling the Mac's memory; a verified
signature is no longer also shown as a `signature.asc` attachment, which could
hang Mail on send and lose the message; a mail that is only an attachment no
longer shows its file name outside the encrypted part; a signed PGP message
whose signature was cut off says so instead of passing for unsigned mail; an attached
text file with Windows line endings arrives unchanged instead of with an extra
carriage return on every line; signed mail names the hash gpg used in
its header (`micalg`) instead of always SHA-256; an encrypted send needs
a resolved key for every To, Cc and Bcc address and fails otherwise, instead of
going out encrypted to fewer people, as old ciphertext after an edit, or as
plaintext.

New: Autocrypt, protected subject lines, encrypted drafts, the offer policy and the weekly check for
revoked and replaced keys described above.
The app registers its own launch agent with `SMAppService` instead of the cask
writing one, which Homebrew 7's sandboxed cask steps can no longer start.

Performance: PGP detection runs before hashing so plaintext mail costs almost
nothing, the caches of decoded and sent messages are bounded, `gpg --card-status` no longer runs on
every send, and one stuck XPC call or gpg run no longer stalls Mail's viewer for
every message.

Full detail, including what is still open, is in [SETUP.md](SETUP.md).

## Architecture

MailKit extensions are sandboxed and a sandboxed process cannot spawn `gpg`, so
there are two processes:

- **`MailGPG.app`** — unsandboxed background helper, runs GPG, exposes results
  over XPC. Its launch agent ships in the bundle
  (`Contents/Library/LaunchAgents`); opening the app registers it with
  `SMAppService`, and launchd starts the helper at login.
- **`MailGPGExtension`** — the sandboxed MailKit extension Mail loads. All UI,
  no crypto; everything goes through XPC.

The helper accepts XPC connections only from a binary signed by the same team,
and never handles your private key or passphrase — gpg-agent does.

## Releasing

The pipeline in `.github/workflows/release.yml` builds, signs with Developer ID,
notarizes, staples, publishes a GitHub release and updates the Homebrew tap.
It is not set up for this fork (no signing secrets, no tap repository), so tags
publish nothing. Once it is, push a tag:

```bash
git tag v1.0.0 && git push origin v1.0.0
```

It needs a Developer ID Application certificate (an Apple Development
certificate signs local builds but cannot be distributed), an app-specific
password for notarization, and the tap repository. Setup is in
[`.github/workflows/SECRETS.md`](.github/workflows/SECRETS.md).

## License

GPL-3.0, as upstream. Original work by [Marcel Haupt](https://github.com/mahaupt).
