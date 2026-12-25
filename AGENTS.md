# mailgpg: agent instructions

The owner's fork of mahaupt/mailgpg: OpenPGP for Apple Mail as a MailKit extension plus a host app that talks to
GnuPG over XPC. README.md lists what the fork changes; SETUP.md the remaining fixes and how to test them.

## Commands
- Setup once per clone: `brew install gnupg pinentry-mac swiftlint jscpd`.
- Check (the hook runs it): `swiftlint lint --strict` from the repo root (the test folders' nested configs only
  merge from there).
- Dead code and duplication (gate.json): jscpd per commit (`.jscpd.json`, threshold today's 0.5%); `swiftlint analyze`
  over a fresh build log per push, against `.swiftlint-baseline`. Both baselines only shrink: lower them after a fix,
  never to let a finding in.
- Full suite (CI): `xcodebuild test -project MailGPG.xcodeproj -scheme MailGPG -destination 'platform=macOS'
  -derivedDataPath build/DerivedData CODE_SIGN_IDENTITY="" CODE_SIGNING_REQUIRED=NO CODE_SIGNING_ALLOWED=NO`.
- Every `xcodebuild` call gets that `-derivedDataPath` (git ignores `build/`), also with `-only-testing`: without it
  the output stays in ~/Library/Developer/Xcode/DerivedData after the worktree is gone.
- Build and install on the owner's Mac: `./build.sh` (`--test` runs the tests first and installs only if they
  pass); it signs with his team and replaces /Applications/MailGPG.app: only when he asks.
- Release: not set up for this fork (no signing secrets, no tap repository), so a tag publishes nothing; README.md
  "Releasing" says what it needs. Once it is: a patch tag (only Z raised) goes out without asking; a minor or major
  one (Y or X raised) only with the owner's OK (owner 2026-11-22). Unsure which: ask. A failed release run: fix it
  and tag the next patch.

## Differences from the global standards
- Branches: work happens on `pyxzl`; `main` tracks upstream (mahaupt). CI's test workflow runs on main and pull
  requests only.
- Public repo, self-contained (owner 2026-11-09): configs (.swiftlint.yml) are copies from his standards repo.

## Rules
- Swift 6 language mode, every target nonisolated by default: Mail calls the MailKit handlers and XPC calls
  `GPGServiceImpl` off the main thread, and Swift 6 crashes a main-actor method called there. Mark only UI
  `@MainActor`; `XPCIsolationTests` calls the real service over XPC, `HandlerIsolationTests` the MailKit
  handlers on a background queue.
- `MailGPGTests` runs inside the app; `MailGPGExtensionTests` compiles the extension's and Shared's sources itself, so
  a new Shared file goes into all three targets (app, extension, `MailGPGExtensionTests`).
- Lenient UTF-8 decodes of headers, armour and gpg's output are deliberate; each `swiftlint:disable:next
  optional_data_string_conversion` says why. Strict decodes everywhere else.
- Decode what gpg writes with `String(gpgOutput:)`: user IDs can hold Latin-1 bytes, which read as U+FFFD. Never
  match an address that holds one.
