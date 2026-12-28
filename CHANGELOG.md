# Changelog

All notable changes, per released version. trove is pre-1.0, so minor versions
may carry behavior changes. The most recent releases are also summarized in the
README; the full history and the pre-1.0 development milestones live here.

## v0.32.16 — 2026-12-28

**Unlocking the built-in database lands on Home instead of its database list.**
Face ID / Touch ID auto-open at launch, manual Touch ID unlock and password
unlock all stay on Home, where the built-in database's 2FA codes and database
card live. External databases still open to their entry list. (#573)

## v0.32.15 — 2026-12-28

**On phones, databases with no subfolders skip the redundant Folders screen.**
Opening one now goes straight to its entry list, with the database name in the
navigation bar instead of a folder button that only led to a lone Root row.
Databases with real subfolders keep the folder chooser. (#571)

## v0.32.14 — 2026-12-28

**The built-in database shows "Built-in database" instead of its app-data
path.** Its filesystem location is hidden in the title bar, Home and Open
database cards, unlock chip, database switcher, linked-copy comparison and
save/remove messages. External databases still show their real paths. (#569)

## v0.32.13 — 2026-12-28

**Password fields all have an eye toggle, and phone dialogs are full screens
instead of dismissible popups.** Every password input — unlock, entry form,
new database and built-in setup — now has its own eye button to reveal or hide
the value. On phones, dialogs, the command palette and popovers fill the screen
below the header with no tappable backdrop; first-run built-in database setup
covers the whole window and cannot be dismissed until the database is created.
(#567)

## v0.32.12 — 2026-12-27

**Sync links between databases, with per-folder rules and direction.** Database
Sync gains a Sync links view: link two databases, add folder rules mapping a
folder in one database to a folder in the other, and choose two-way, A to B
only, or B to A only for each rule. Links can be enabled, synced automatically
when both databases are open, or run on demand.

One-way rules mirror the source folder into the target, including moving and
removing entries so filtered data disappears from the target. Two-way rules
merge edits, propagate deletions, and resolve conflicts by newest modification
while keeping the other version in KDBX history. Circular graphs containing a
one-way rule are detected and shown before saving. With no links configured,
nothing changes. (#556)

## v0.32.11 — 2026-12-27

**A built-in primary database, and authorized databases reopen with one
biometric unlock.** On first launch Trove creates its own `Trove.kdbx` in its
app-data folder after you choose a master password. It is always available,
becomes the default folder for two-factor codes, and is protected by the same
KDBX encryption as any other database.

Each database can be authorized on a given device to open automatically when
Trove starts. Enabling it stores the database's master password behind Face ID
or Touch ID. At launch Trove asks for biometrics once, then opens the built-in
database together with every other authorized database on that device; if the
prompt is cancelled or biometry is unavailable, it falls back to the unlock
screen. The toggle is on the unlock screen, and in the database switcher for
unlocked databases. (#554)

## v0.32.10 — 2026-12-20

**Two-factor codes can be added directly from the Two-Factor Authentication
page.** Add code accepts a pasted `otpauth://` URI or a QR image and stores each
code as a normal KDBX entry: the full URI in its Protected `otp` field
(KeePassXC's format), the issuer as `Title`, the account as `UserName`, and
`_TroveType = totp` so it has the shield icon and a code/account detail view.
A code can use the default 2FA folder or a custom folder chosen for that code
alone.

The default location is shown on the 2FA page and can be changed. Until one is
chosen, `2FA` in the first unlocked writable database is suggested and
remembered on the first add. Changing the default inside one database moves the
standalone `totp` entries from the old default folder into a new folder, which
must not already exist; login entries with an attached `otp` and codes in custom
folders stay put. Changing to another database leaves existing codes where they
are — the 2FA list finds every code by its `otp` field, wherever it lives.
(#549)

## v0.32.9 — 2026-12-20

**The unlock page fills the phone screen, and spacing comes from each page's
layout.** On the phone, the unlock page no longer sits in a bordered, padded
card inside the page: Unlock and Face ID span the full width, "Remember with
Face ID" sits with the password field above them, and an empty error line no
longer leaves a gap above the button. Across Home, 2FA, Open database, entry
detail, attachments, dialogs, popovers and history, spacing is set by each
container's gap instead of margins that assume a neighbour exists, so a missing
optional section no longer leaves a stray gap. About 40 inline styles moved
into the stylesheet, and the entry form's attribute row no longer overflows.
(#546)

## v0.32.8 — 2026-12-19

**Open database is a page in the main window instead of a popup.** It sits
where Home and 2FA do: a header, then "Choose file…" (on the phone "Choose
from Files…") and "New database" under the title, then the databases opened
before, each with Unlock or Open. There is no footer bar, so the empty gap
the popup left on the phone is gone. Home's Open database button, Cmd+O, the
command palette and the database switcher open it; Esc, Home and the phone's
back bar leave it. (#544)

## v0.32.7 — 2026-12-19

**The iPhone app keeps its databases across updates and takes in iCloud
conflicts.** A database picked in Files is now opened where it is, in iCloud
Drive or another provider, instead of as a temporary copy, and Trove keeps a
security-scoped bookmark for it, so the Databases list survives app updates,
moves and renames. Paths inside the app's own folder follow it to its new
location after an update, and Face ID enrolment survives updates too. Reads
and saves go through the iOS file coordinator, so the provider brings the
latest copy down before Trove reads or merges it, and saves replace the file
the way the provider expects. (#541)

When the phone and another device both save while out of touch, iCloud keeps
one save as the file and the other as a conflict version. Trove now merges
those versions in on unlock, reload and each change check, with the usual
entry merge: the newer change to an entry wins and the other goes into its
history, from where it can be restored. Only merged versions are marked
resolved. trove-core gains `Database::merge_copy` for such copies. (#542)

## v0.32.6 — 2026-12-18

**The phone header stays usable over dialogs, and its icons are larger.**
Dialogs on the phone open below the persistent header instead of under it,
so Settings no longer loses its top edge, and a dialog taller than the
screen starts at its top and scrolls instead of overflowing out of reach.
Home, Settings and Switch database in the header close any open dialog
first, so Home with Settings open now goes Home. Tapping the Trove logo or
title goes Home too, and the header icons are 1.5x larger: 28px icons in
44px buttons. (#539)

## v0.32.5 — 2026-12-18

**Every action button shares one style, and the phone header is leaner.**
The standard buttons now come from one base in a single stylesheet: same
height, padding, radius, type and centred icon+label row, with 44px touch
height on phones; Unlock and Touch ID are a matched pair, Home's View all,
database and New/Open database buttons share the same base, and entry-form
icons no longer need inline alignment hacks. The Database Sync styles moved
into `styles.css`, so the app loads one stylesheet. The persistent phone
header drops its Two-Factor Authentication and Open database icons, which
duplicated Home's View all and Open database controls, leaving Home, Switch
database and Settings. Dependency updates: `ssh-key` 0.7.0 (with its
`Mpint` API migration), `actions/setup-node` 7.2.0 and
`softprops/action-gh-release` 3.0.6. (#534, #535, #536, #480, #497)

## v0.32.4 — 2026-12-18

**TOTP codes no longer spin on a just-crossed window.** When a TOTP reply
arrives just after a window boundary (or reports a truncated remaining
validity), the expiry moves forward by one period instead of re-fetching in a
tight loop that left the code stuck on `Loading…`. The Home 2FA preview now
shows the real remaining time; otherwise unchanged from v0.32.3.

## v0.32.3 — 2026-12-18

**The iPhone header has even spacing and pressed icons stay inside it.** The
phone header's minimum height counted the notch's safe-area inset, so the row
had no space below it and a pressed header icon ran into the border. The
header now has 10px above and below its row and 14px at the sides, the icons
are 38px squares, and a tapped icon no longer stays highlighted on touch
screens. (#530)

## v0.32.2 — 2026-12-17

**The iPhone Home page shows live two-factor codes and its layout is fixed.**
The Two-Factor Authentication button on Home becomes a section that previews
the first three one-time codes, in the order the 2FA screen lists them, as
live rows with countdown, copy and tap-to-open, and a View all button for the
full list. With no codes, the section says why: no database yet, every
database locked, or no entry with 2FA. The New database and Open database
buttons lay out icon and label on one centred row at touch height, instead of
stacking the icon above the label. The build version moves under "Trove" in
the phone header, where it no longer squeezes the 2FA content, and the header
icon matches the height of the brand text. (#528)

## v0.32.1 — 2026-12-17

**Home stays on Home after removing the last database; otherwise unchanged
from v0.32.0.** Removing the final database from Home no longer opens the
Open database modal automatically, keeping the Home empty state until you choose
to open or create a database.

## v0.32.0 — 2026-12-17

**iOS UI polish.** The iPhone Home page is simplified to the Two-Factor
Authentication card, the registered databases list with Unlock/Open actions, and
one New database and Open database button; the redundant Home heading, mobile
Home bar, quick-actions section and Settings card are gone, with Settings still
available in the persistent header. The mobile header uses a larger Trove icon
and wordmark and shows the build version at the top right. Mobile page bars
carry each page's own title and hide duplicate content headings, and mobile
panes, cards, modals, popovers, toasts and Database Sync layouts guard against
horizontal overflow with `viewport-fit=cover` and `overflow-x: hidden`.

**All-Linux CI and release pipeline.** Every workflow job now runs on Linux
through the runner gate; there are no GitHub macOS or Windows runners. CI adds
Linux cross-target checks for both Apple targets and `x86_64-pc-windows-gnu`.
The release workflow cross-builds the macOS CLI binaries and universal desktop
`Trove.app` on Linux, signs/notarizes them when secrets are present, and
uploads `Trove_<version>_universal.app.zip` instead of a `.dmg`; the native
Windows release zip and Tauri installer are no longer produced on Windows.
TestFlight, App Store Connect config and crates.io publishing are unchanged.

## v0.31.1 — 2026-12-17

**AppIcon parity for XcodeGen builds and automated App Store Connect config.**
App behaviour is unchanged from v0.31.0. The iOS XcodeGen spec now sets
`ASSETCATALOG_COMPILER_APPICON_NAME: AppIcon`, so regenerating the Xcode
project keeps the Trove app icon; the Linux `accord` build already passed
`--app-icon AppIcon`. The release pipeline adds an `app-store-config` job after
TestFlight upload: it verifies the pinned `asc` 0.3.0, waits for the new build
to become VALID, and applies the committed `app-store-connect.yaml` to attach
the latest processed build and enforce the internal beta group and tester state,
without submitting for review or deleting data.

## v0.31.0 — 2026-12-17

**Home page, 2FA codes list and mobile header.** Launch now lands on Home
instead of auto-opening and unlocking the last database; biometric unlock is
still offered explicitly when opening or unlocking a database. Home lists the
registered databases with their lock state and Open/Unlock actions, offers
Open/New database and Settings quick actions, and links to a Two-Factor
Authentication card; a fresh start no longer forces the Open-database modal.
The Two-Factor Authentication view groups TOTP entries by database with live
codes and countdowns, shows title, account and issuer, copies codes with the
12-second clear, and opens the entry on click; locked databases prompt to
unlock. The desktop keeps its three-pane layout with Home and 2FA navigation in
the sidebar. On mobile, a persistent header shows the Trove icon and title with
Home, Two-Factor Authentication, Databases, Open database and Settings actions
across the app, and light/dark controls move into Settings.

## v0.30.0 — 2026-12-17

**Phone layout and opening databases from Files.** On phone widths (and
coarse-pointer screens up to 1024px wide in landscape), the unlocked app now
shows one pane at a time with a compact navigation bar and a back control;
desktop keeps its three-pane layout. Trove declares the `kdbx` document type
and handles Files and share-sheet opens, including cold launches: opened
databases are copied into Trove's inbox, registered and selected as locked.
Typing a password while the recents list is still loading is no longer wiped
when the first registered database replaces the placeholder. README's changelog
now keeps the ten most recent release summaries.

## v0.29.0 — 2026-12-17

**Two-factor import UI and build numbers in the app.** Entries without a
one-time password now have an Add 2FA action in the desktop app: paste an
`otpauth://` URI or choose a QR image, preview the parsed issuer, account,
digits, period and algorithm, and save it so the live code appears. Release
builds show their build number beside the version in the title bar, e.g.
`0.29.0 (3)` on TestFlight, and CI asks GitHub to auto-merge ready
same-repository PRs once CI, Desktop CI and iOS CI pass. Biometric unlock
now works on the iPhone with Face ID or Touch ID, and Trove remembers the last
open database to prompt for unlock on launch. The iPhone app icon now matches
the desktop app artwork, and the `.buildbox.toml` header documents that the
build image runs on Linux x86-64, Linux arm64 and Mac hosts.

## v0.28.1 — 2026-12-16

**Fixes for the iPhone app and the crates.io release.** The iPhone app now uses
the Trove key icon instead of the default Tauri placeholder icon, and opening a
database picked in the Files app works: the iOS dialog returns a `file://` URL,
which is converted to a local path (also for creating databases, attaching files
and importing TOTP QR images); creating a database there also removes the empty
placeholder the iOS Save dialog leaves behind. The `trove-core` crate now builds
for crates.io again: rebuilding an entry's history uses `keepass` 0.17's public
API instead of the fork-only `EntryMut::edit_history`. CI's Deny jobs install
`cargo-deny` directly instead of pulling a Docker Hub image.

## v0.28.0 — 2026-12-16

**Two-factor authentication, linked databases and an iPhone app.** Entries with
a one-time password show a live TOTP code in the desktop app, with a countdown
and a copy button, and codes can be imported from a QR image or an
`otpauth://` link, Steam included; the `otp` secret never reaches the UI.
"Vault" is now "database" throughout, including `TROVE_DATABASE_PASSWORD`, with
a deprecated `Vault` alias kept in `trove-core`. A database's metadata is shown
and edited from the CLI and the desktop app, including a link UUID that marks
copies of the same database; the desktop app groups linked databases and adds a
Database Sync view that compares their entry revisions and copies a chosen entry
into the other. Editing an entry keeps each field's Protected flag, the desktop
leaves passkey attributes untouched, and `materialize` paths expand `$HOME`. The
desktop database list shows each database's full path, marks a read-only one,
and gains save and remove actions; the Library sidebar section is removed.

Trove now builds, signs and passes CI for its iPhone app on Linux (iOS 26 as the
minimum), and a `vX.Y.Z` tag releases that build to TestFlight once per version.
Dependencies are updated throughout, including `keepass` 0.17.0 through a fork.

## v0.27.1 — 2026-11-01

**Maintenance release; trove's behaviour is unchanged from v0.27.0.** Scheduled
fuzzing is back: it now uses a pinned nightly toolchain, because newer nightlies
fail to build `ssh-key` 0.7.0-rc.11 (rust-lang/rust#165263). The conformance
suite also handles KeePassXC 2.8, whose `--version` output depends on how the
binary is launched, so CI passes again on macOS. (#413)

## v0.27.0 — 2026-10-26

**Select database passwords by path suffix.** The `databases:` map in
`.env.trove.yaml` accepts keys such as `homelab/docs/work.kdbx` alongside
existing filename-only keys. The longest matching suffix wins, using whole
path components, so copies with different passwords can share one credentials
file. Relative paths include the caller's working directory, and symlink
aliases are preserved for matching. Existing filename entries and the
exported `TROVE_DATABASE_PASSWORD` override keep working.

**Update SSH cryptography dependencies.** The SSH backend moves to the upstream
`ssh-key` 0.7.0-rc.11 release candidate to use patched `crypto-bigint` arithmetic,
and `ctutils` is updated for its constant-time fixes. These resolve
RUSTSEC-2026-0387 and RUSTSEC-2026-0385. Agent-selected RSA signature hashes
continue to use the existing stable RSA implementation.

## v0.26.1 — 2026-10-18

**Release assets are attested.** Every file a release uploads now carries a
build-provenance attestation signed by trove's release workflow, which the
Homebrew tap requires before its formula and cask move, so this is the first
release `brew install` can follow since v0.24.0. Check a download with
`gh attestation verify <file> --repo antimatter-studios/trove`. Nothing else
changed from v0.26.0. (#405)

## v0.26.0 — 2026-10-18

**Capability settings documents.** An entry now says which capability uses
its secrets, and under what rules, in one XML document per capability:
`EnvAgent.settings` (what `trove exec` exports), `Materialize.settings` (which
attachments are written where on unlock) and `GpgAgent.settings` (which GPG
keys the agent serves), beside KeePassXC's `KeeAgent.settings`. A document
holds rules and the names of fields and attachments, never a value. No
document means the capability is off: `trove exec` exports nothing from an
entry without `EnvAgent.settings`, and the `TROVE_<TITLE>_*` fallback names
are gone. A group or the database can hold the same documents in `CustomData`,
with defaults only, so a folder never grants; an entry's items inherit from
its folders, the nearest value winning, and constraints only tighten. During
the transition `Exec.*` and `Materialize.*` fields and a `gpg-priv` attachment
still count as a document; `trove settings migrate` converts a database, and
`trove add file` writes the document. A KeePassXC open-and-save keeps every
document, measured by an oracle test. (#397, #399, #400)

**Commands for them.** `trove env-agent add|remove|disable|defaults`,
`trove materialize add|remove|disable|defaults`, `trove gpg-agent
enable|disable|defaults` and `trove ssh-agent enable|disable` edit the
documents on the database file or through the daemon; `trove settings show
[--effective] [--json]`, `edit`, `validate` and `migrate` inspect and edit any
of them. `trove env-agent add antimatter-studios/gitea GITEA_TOKEN --field
gitea-token` is all it takes to hand an agent a token through `trove exec`.
The desktop app gains Environment and GPG agent sections, a materialize editor
that shows a folder's directory as inherited, and folder defaults in Edit
Folder. (#401, #402)

**Touch ID approval.** An item with `confirm="true"` hands its secret over
only after a fingerprint: the daemon asks before `GetField` or `Get` returns
it, and the GPG agent before signing or decrypting with such a key. Where no
approval can be asked, the secret is refused rather than released on the
strength of the unlock. One approval covers the item for its `lifetime`.
(#403)

**Shell exports.** A variable whose settings say `export="shell"` is also
exported by `trove unlock --export` and set in the session subshell. (#404)

**`.env.trove.yaml` replaces `.env.trove`.** `--env` reads one YAML file:
database passwords under `databases:`, keyed by database filename, and other
variables under `environment:`. The dotenv `.env.trove`, its
`TROVE_DATABASE_<NAME>_FILE` profiles and the bare filename-to-password map are
retired outright and refused with directions to convert, and `trove doctor`
reports a leftover `.env.trove` as a failure. This deliberately breaks the
config-file promise in `docs/stability.md`, which now says so. Convert by
moving each password under `databases:` and every other variable under
`environment:`, then delete the old file. (#396)

**`trove exec` grows up.** Before settings documents, an entry could already
map several variables, each to any field or, with `@<attachment>`, to an
attachment's path (`Exec.PGUSER=UserName`, `Exec.PGPASSWORD=Password`); those
fields now count as an `EnvAgent.settings` during the transition (#374). Without `--database`, exec reads the databases
unlocked in troved with `TROVE_SESSION` and no password (#382). On Linux its
files go to a memory-backed directory rather than disk-backed `/tmp` (#363).

**SSH keys load in more forms.** Passphrase-protected OpenSSH keys are
decrypted with the entry's Password, as KeePassXC's agent does (#365); PuTTY
`.ppk` keys are read (#373) and imported (#384); ECDSA P-521 keys load, and DSA
says why it is skipped (#357). `trove import-ssh` bootstraps a database from
`~/.ssh` (#371), and `trove ssh-agent add` takes a glob or `--tag` to fill a
private agent in one go (#369). A KeeAgent lifetime now applies on trove's own
agent, not only the forwarded copy (#361). Entries pointing at an external key
file are reported rather than silently ignored (#366), and every skipped key is
listed with its reason in `unlock` and `status` (#358).

**GPG.** Passphrase-protected `gpg --export-secret-keys` exports are accepted
(#381). `trove gpg-agent import` puts a database key's public half into gpg's
keyring, without which gpg never asks the agent to sign (#372). `gpgconf
--kill` and `--reload` get answers instead of `Unknown_IPC_Command` (#345).

**Checks and reports.** `trove doctor` checks the setup around trove and says
what to fix (#370), including gpg's keyring and where materialized files live
(#386). `trove analyze` gains `--reuse`, `--weak`, `--age` (#378) and
`--expired`, and `trove health` runs them all as one report (#387). `trove
status --verbose` lists what each database serves (#385), and `materialize-status`
says whether each file is in memory or on disk (#376).

**Entries.** Expiry dates (#379) and built-in icons (#388) can be set and
shown, as KeePassXC stores them. Steam Guard codes match KeePassXC's, and HOTP
entries are refused instead of misread as TOTP (#377).

**Daemon.** `troved --resident` stays up after the last lock, with launchd,
systemd and `brew services` units in `packaging/` (#368). Materialize changes
made while unlocked take effect at once (#375). On Windows, troved hands out
agent pipe names, retries busy pipes (#364) and serves the OpenSSH agent pipe
when it is free (#367). The server moves into `troved::server::serve` (#380).

**Security.** Session codes are compared in constant time (#348), the daemon
is non-dumpable on Linux (#349), and `trove clip` no longer puts the
clipboard's hash on argv, where `ps` showed it (#354).

**Compatibility.** Every attachment in a KeePassXC-written KDBX 3.1 database is
read, fixing two keepass-rs reader bugs (#360), and trove's save path is
tested through every cipher, KDF and compression (#359). `trove-core` owns its
challenge-response key type instead of re-exporting keepass-rs's, a breaking
change for its YubiKey API (#355).

**Project.** cargo-deny checks licences, bans and sources (#350); fuzz seeds
are committed and replayed on stable (#352); scope decisions move to
`docs/scope.md` (#346) and the README lists what shipped (#351). Test and
lockfile fixes: #347, #362, #383.

## v0.25.0 — 2026-09-30

**`trove sync`, a two-way sync with another copy of the database.** `trove sync
<OTHER>` merges another copy of `--database` (in a synced folder, on a USB stick,
on a network share) into it, saves, and atomically replaces the other copy with
the result, so both end equal. A missing copy is created with `--database`'s own
credentials, and a copy that brings nothing new is left untouched. (#336)

**Saves merge other writers' changes instead of refusing.** Saving a database that
changed on disk since it was opened used to fail with `StaleWrite`. Now `save()`
merges the other file in (the newer change to an entry wins, the other goes into
its history) and writes, checking again before and after the rename. Permanent
deletes record `DeletedObjects`, so the other copy loses the entry instead of
bringing it back. `StaleWrite` is left for files that cannot be merged. (#335)

**Attachment fixes in the keepass-rs fork.** trove now builds keepass-rs 0.15.0
from the antimatter-studios fork, pinned by commit, carrying fixes sent
upstream. Removing an attachment no longer shifts every later attachment onto
the wrong bytes on save; deleting an entry also drops attachments only its
history used; changing or removing an attachment files a history version; and
`trove merge` takes attachment changes from the source instead of silently
reverting a rotated SSH key. (#331, #332, #333, #334)

**ECDSA keys that failed to load now load.** About one ssh-keygen P-256 key in
256 has a private scalar shorter than the curve size, which the SSH key parser
rejected with "length invalid". (#343)

**A clear error for an out-of-date daemon.** A new CLI talking to a `troved`
still running from an older version now says which versions they are and how
to restart, instead of printing a raw `unknown variant` error. (#337)

**Toward 1.0.** `docs/stability.md` writes down what 1.0 will promise and the
deprecation policy (#338). The `--json` output of all 16 commands that take it
is documented and pinned by tests (#341). `trove-core` settles its public API:
`Error` and every public struct are `#[non_exhaustive]`, `SearchQuery` and
`SearchFieldFilter` gain builders, and `GROUP_POSITION_KEY` is private — a
breaking change for callers of `trove-core` that build these with struct
literals (#342).

**Release pipeline.** The macOS DMG and the `trove`/`troved` binaries are
notarized, not only signed (#340). The fuzz targets run nightly (#339).

## v0.24.0 — 2026-09-29

**Drag and drop in the desktop sidebar.** Drag a folder to reorder it among its
siblings or to move it into another folder; drag an entry from the list onto a
folder to file it there. Dragging moves; holding Option (Ctrl on Windows and
Linux) copies. The carried card says move or copy and turns green or red for
whether the folder under it takes the drop. Resting on a closed folder for a
second opens it. Folder order is stored per group in `CustomData` under
`Trove.Position`, since keepass-rs keeps no order of its own; trove-core gains
`Database::set_group_order` and `GroupSummary::position`. The window also stops
behaving like a web page: text is selectable only where it is worth copying,
and right click no longer opens the webview's page menu. (#325)

**Entry history kept on trove's own edits.** Like KeePassXC, saving now files
an entry's previous state as a history version for every entry trove changed,
trimmed to the database's `HistoryMaxItems` / `HistoryMaxSize`. Before this, an
edit in trove silently dropped the value it replaced from a database shared with
KeePassXC. Removing a field now updates the entry's modification time, so merges
see it. (#326)

## v0.23.0 — 2026-09-29

**Close one private SSH agent socket.** `trove ssh-agent close [SOCKET]` tears
down a socket that `trove ssh-agent empty` handed out, and leaves the others and
the main agent alone. It closes `$SSH_AUTH_SOCK` when no socket is named. Before
this, `trove lock` was the only way to release a private socket, so a script that
ran repeatedly against an unlocked database reached the 32-socket limit.
`trove ssh-agent sockets [--json]` lists the open private sockets and the keys on
each. The limit error now names both commands. (#221)

## v0.22.0 — 2026-09-29

**Edit and delete folders in the desktop app.** The sidebar pencil opens Edit
Folder, which holds the folder's tags and a Delete folder button. Deleting
lists every entry in the folder's tree before asking you to confirm; a tree with
no entries is deleted straight away. A deleted folder goes to the recycle bin,
contents and all, or is destroyed if it is already there.

**The recycle bin stands apart.** It is pinned at the bottom of the sidebar,
above Data lock, instead of sitting among the folders, and selecting it lists
everything in it, including entries inside deleted folders. It is found by the
database's recycle-bin setting, so a folder that happens to be named "Recycle Bin"
stays an ordinary folder. `trove-core` gains `Database::recycle_bin_path`.

**Folder badges count the whole tree.** A folder's badge counts every entry
under it once, so a folder holding only subfolders no longer shows 0, and Root
no longer counts what is in the bin. Clicking a folder also opens or closes it.

**Current GitHub Actions.** Checkout, setup-node, the artifact actions and
tauri-action move to their current major versions.

## v0.21.1 — 2026-09-28

**Cleaner local development builds.** Optional Chore tasks run a guarded,
background sweep of Cargo artifacts older than seven days. The lifecycle hook
runs for Chore commands; direct Cargo, IDE, and CI builds remain unchanged.

**Pinned workflow actions.** GitHub Actions now use immutable commit SHAs, with
weekly Dependabot updates to keep those pins current.

## v0.21.0 — 2026-09-28

**More output for scripts and agents.** Read and status commands now support
`--json`, including daemon status, idle time, materialized files, SSH/GPG agent
keys, keychain status, and password audits. `trove describe` reports safe entry
metadata, including user-defined `About.*` attributes, without revealing
secrets. Search can filter unprotected custom fields (including exact
`NAME=VALUE` matches), tags, and attachment names. Value-printing commands can
emit Base64 for reliable piping.

**Recursive group copy and move.** `cp -r` and `mv -r` operate on complete
group trees; copy supports dry runs and drops `Materialize.*` settings by
default. `edit --unset` now reports an error when the named field is absent,
instead of claiming success. The test fixtures now exercise the behavior their
names describe.

## v0.20.0 — 2026-09-25

**Unlock can select a password for each database from `.env.trove`.** Use a YAML
map keyed by exact database filename, or dotenv profiles that pair
`TROVE_DATABASE_<NAME>_FILE` with `TROVE_DATABASE_<NAME>_PASSWORD`. This makes
unlocking several databases in one directory work with `trove unlock --env`;
the existing `TROVE_DATABASE_PASSWORD` remains available and takes precedence.

## v0.19.0 — 2026-09-23

**Unlock can be filtered by native KDBX tags.** `trove unlock --filter gitlab`
enables only entries tagged `gitlab`, including tags inherited from their
groups. This gives SSH a smaller identity list when a server refuses keys
offered too late. Entry and group tags can be listed and edited through the CLI;
the desktop app displays and edits them too.

**Favorites are stored as the native `Favorite` tag.** The desktop star and
Favorites view remain; the generic tag display hides `Favorite` for a cleaner
UI. The obsolete `_TroveFav=1` custom field is ignored, not migrated: toggle the
star to add the native tag to an entry.

## v0.18.0 — 2026-09-23

**`unlock --detach` unlocks the database and gives you your prompt back.** The two
existing modes both answer the same question — where does the session code go —
because a process cannot set a variable in the shell that launched it. So
`unlock` either launches a subshell with `TROVE_SESSION` set, or prints
`export TROVE_SESSION=…` for `eval` to consume. Neither fits the commonest case:
unlocking so that `ssh`, `git` and `gpg` work, in the shell you are already in,
with the history and jobs you already have.

`--detach` is that case. The database unlocks exactly as it always does — both
agents serve its keys, `Materialize.*` entries are written to disk — and no
session code is minted at all. Not minted and withheld: **not minted**. A code
nobody holds is not a tidy loose end, it is a live extraction capability sitting
in daemon memory for the life of the unlock, and the point of the flag is that
the gate is never opened rather than opened and abandoned. `get` and
`materialize` are therefore refused in that shell, which is the accurate
description of what you asked for; `ssh`, `git` and `gpg` keep working, because
they go through the agents and never needed a code. Use `--database <PATH>` to read
offline, or unlock again without the flag if you wanted a session after all.

Detaching one database leaves an existing session alone. `unlock` is additive
across databases, so revoking the session of a shell still using it would be a
surprising way to open a second database.

### Removed

**`--no-shell` is gone.** It was an alias for `--export`, and it read like a
statement about your terminal when it was really about `eval` — which made it
the obvious flag to reach for when you wanted the behaviour `--detach` now
provides, and the wrong one. Two near-synonyms in `--help` were the confusion,
so it is removed rather than hidden: a script still passing it fails loudly
instead of quietly selecting a mode nobody asked for. Pass `--export` for the
`eval "$(trove unlock …)"` handoff, which is what `--no-shell` always did.

### Fixed

**`unlock --export` quotes the socket path it prints.** Export mode's output is
consumed by `eval`, but the healed `SSH_AUTH_SOCK` value went out unquoted. That
path is discovered at runtime from a live agent or from launchd, not a constant
this code controls, so whitespace or a shell metacharacter in it would break the

## v0.17.4 — 2026-09-20

**Entry paths in the desktop app are relative to the folder you are in.** The
path field was absolute and saving reset the folder to All Entries, so every
save lost your place in the tree. Typing `ssh` inside `Infra` now creates
`Infra/ssh`; a leading `/` escapes to the root, so `/Personal/thing` goes where
it says regardless of where you are standing. The field previews where a path
will land. Editing shows the path relative to the current folder, because
showing the full path would re-prefix it on save.

**Saving stays where you are** unless the entry has left the view, and only
then follows it. Editing an entry in a subfolder while browsing its parent no
longer navigates deeper for no reason.

**A folder lists what is filed directly in it**, the way a file browser does —
subfolders are things you click into, not contents that spill into the list.
Its badge counts that rather than the whole subtree, with the recursive total
moved to a tooltip.

Two bugs found by using the app rather than testing it. Pressing **New entry**
while the edit form was open kept the previous entry's values on screen and
would have saved them as a duplicate of that entry — the form was never keyed,
so React reused it and its state initialiser did not re-run. And a new entry no
longer arrives with a **generated password**: most new entries record a
credential that already exists, and in a password manager a value nobody asked
for is alarming before it is convenient, because nothing on screen says whether
it was generated, leaked in from another entry, or a bug. The generate button
beside the field covers the other case in one click.

## v0.17.3 — 2026-09-18

**Attributes are editable in the desktop app, not just copyable.** The detail
pane showed an entry's attributes and let you copy them, and that was all —
adding or changing one meant leaving the app for KeePassXC or the CLI. That is
not a rare corner: a `git.token` attribute is how the credential helper is told
to send a personal access token rather than the web login, and there was no way
to create one from the app that stores it.

The edit form now has an Attributes section with name/value rows, add and
remove. Saving reconciles: what is present is set, what was removed is deleted.

Three things it deliberately refuses to do, each of which would lose data
quietly. `_Trove*` and `Materialize.*` are hidden from the form and survive a
save that never mentioned them, so editing an entry's username cannot destroy
its materialize config. An attribute may not be named `Title`, `UserName`,
`Password`, `URL` or `Notes` — attributes are written after the standard
fields, so a `Password` attribute would replace the password just typed and
then vanish from the attribute list, leaving nothing on screen to show where it
went. And names are stored exactly as given, because trimming them would rename
an existing attribute as a side effect of saving something else.

## v0.17.2 — 2026-09-18

**The git credential helper sends a `git.token` attribute when the entry has
one.** Forges increasingly refuse account passwords for git over HTTPS and want
a personal access token instead, but the entry for a self-hosted forge is
usually also the web login — so `Password`, the only field the helper read, was
already holding the site password. Putting the token there cost you the web
login; keeping the web login there meant git could not authenticate.

```
antimatter-studios/git
  Password:   my-web-login       # still logs into the web UI
  git.token:  a1b2c3…            # what git gets
```

`git.token` is an ordinary KDBX custom string field, so KeePassXC shows and
edits it under an entry's additional attributes like any other. The name is
matched case-insensitively, and an empty value counts as absent rather than as
"send nothing", so a half-filled attribute cannot break an entry whose
`Password` still works.

## v0.17.1 — 2026-09-18

**`--env` needs its path attached, and stops eating the subcommand.** `--env`
takes an optional value, and an option whose value is optional consumes
whatever follows it — which is usually the subcommand. So
`trove --database v --env git-credential get` read `git-credential` as the path
and then ran `trove get`. That is the git credential helper's exact
invocation, since `credential.helper` holds everything up to the subcommand
and git appends the operation, so the one command `--env` exists to serve was
the one command it broke, silently, by running a different one.

Bare `--env` still searches for `.env.trove`. **Naming a file is now
`--env=<PATH>`** — the space-separated form no longer works, and says so,
naming the replacement rather than failing as `unrecognized subcommand`.
A `credential.helper` line needs no change: it uses bare `--env`.

Flags were never affected — `--env --keychain status` always parsed, because a
`-`-prefixed token is not taken as an optional value. Only bare words were
swallowed.

## v0.17.0 — 2026-09-16

**`trove cp` duplicates an entry, key material and all.** One SSH key reused
across several machines ends up filed under whichever service it was first
created for, and then the name lies — a key called `antimatter-studios/gitea`
is also what grants shell access to a Raspberry Pi. Giving it a second, accurate
name previously meant `trove get`ting the private key to disk and
`trove add ssh`ing it back, writing a key that had never existed outside the
database onto a filesystem:

```sh
trove cp "antimatter-studios/gitea" "homelab/ssh"
```

Everything the entry holds comes with it — private key, derived `id.pub`,
`KeeAgent.settings`, custom fields, password, every attachment — because a
partial copy looks usable and is not: an SSH entry without its settings blob is
silently skipped by the agent. The copy is **independent and deliberately
unmarked**: nothing records that two entries share key material, because such a
link invites tooling that treats them as one thing, and then rotating the first
key takes the second with it before anyone has rotated that one. Two names for
one key is the transitional state; rotating them apart is the point.

**`trove mv` renames while it moves.** It took a group and nothing else, so
relocating and renaming were separate commands and doing both left a window
where the entry sat in the right group under the wrong name. It now resolves a
destination the way Unix does, and the rule that made it strict survives — the
destination's parent must already exist, so a typo still fails:

```sh
trove mv "a/key" "homelab"       # homelab is a group  -> homelab/key
trove mv "a/key" "homelab/ssh"   # ssh does not exist  -> homelab/ssh
trove mv "a/key" "typo/ssh"      # typo does not exist -> error
```

Both verbs resolve their destination through one function, refuse a path
another entry already occupies, and carry an alias so the pair stays symmetric:
`cp`/`copy`, `mv`/`move`. A move now rebuilds the agent stores as a copy does —
an SSH key's agent comment is its display path, so without that the agent goes
on announcing a path that no longer exists.

## v0.16.0 — 2026-09-16

**An agent with more than six keys can lock you out of a server.** `sshd`'s
`MaxAuthTries` defaults to 6, counted per connection, and every key an agent
lists is offered and counted against it — the publickey query phase carries no
signature, but it still costs an attempt. trove's agent serves every key in
every unlocked database, so a key sitting past the sixth is never reached and the
connection dies with `Received disconnect: Too many authentication failures`,
which reads as the server rejecting you. The agent's order is not stable across
unlocks, so an unchanged setup works at 15:00 and fails at 17:00, and `sshd`
logs a failure from the fourth offer onward, which is what `fail2ban` counts.

**Choose exactly what gets offered.** `trove ssh-agent empty` prints the path to
a new, private agent socket serving nothing, and `trove ssh-agent add <entry>`
puts one named entry's key on it:

```sh
sock=$(trove ssh-agent empty) || exit 1
export SSH_AUTH_SOCK="$sock"
trove ssh-agent add "Infra/s1"
```

Assign first and export second — `export VAR=$(cmd)` returns export's own status,
so a failure passes even under `set -e` and leaves `SSH_AUTH_SOCK` empty, which
`ssh` reads as no agent at all. Every `empty` is a separate socket with its own
keys, so callers running in parallel cannot disturb each other's offers. Key
material never leaves the daemon — a private socket is served by the same agent
code as the main one — and the daemon owns the lifetime, so the sockets go on
`lock`, on idle-lock and at shutdown, and a key that leaves the database leaves
them at the same moment.

**Or let the agent choose, from the server's host key.** An entry can name the
servers its key is for in an `SshAgent.HostKeys` field, and the agent then offers
only the keys that claim the host `ssh` is connecting to:

```sh
trove edit "Infra/s1" --set "SshAgent.HostKeys=$(ssh-keyscan example.com)"
```

Raw `ssh-keyscan` output goes in unedited, which matters because `ssh-keyscan`
authenticates nothing — collecting a host key cannot itself contribute to a
lockout. The agent learns the host from `session-bind@openssh.com`, which `ssh`
sends before asking for identities and separately on every hop of a `ProxyJump`;
that ordering was measured rather than assumed, and the measurement is in
`docs/ssh-agent-session-bind.md`. When nothing claims the host, everything is
offered exactly as before, so switching this on cannot take a working setup
away. `trove ssh-agent which <host>` shows what would be offered without
connecting, and `TROVE_SSH_STRICT_HOSTKEYS=1` makes a miss offer nothing for
callers who would rather find out immediately.

## v0.15.0 — 2026-09-10

**Desktop attachments reach the file.** Adding, replacing, renaming or deleting
an attachment in the app changed the database in memory and stopped there, so the
work survived exactly as long as the window stayed open. Every mutating command
now goes through one path that mutates and then saves — entry save, delete and
favourite included.

**A save says how long it is going to take.** KDBX rotates the master seed on
every write, so every write re-derives the key with Argon2; at KeePassXC's own
defaults that is seconds, and it cannot be cached without encrypting two
versions of a database under one key. The app now measures its own unlock, re-times
each save, and draws the progress bar against that measurement rather than an
invented duration. A picked file appears in the list immediately, marked
*saving*, instead of the list sitting empty and looking broken.

**Attachments are identified by their bytes, not their names.** KDBX stores a
name and a blob and no content type, and the name is whatever someone typed.
PNG, JPEG, GIF, WebP, BMP, TIFF, ICO, AVIF, HEIC and SVG are recognised and
shown as pictures — over a checkerboard, so a transparent image reads as
transparent — and PDF, Zip, gzip, SQLite, ELF, Mach-O and DER are at least named
rather than reported as an opaque blob. SVG offers the picture and the source.

**Adding a file is one action.** "Add file…" and "New" were two matching buttons
for what read as the same thing. One button picks a file that exists; a quiet
link beside it starts a blank one to type into.

Also here: the attachment file picker itself (bytes stored verbatim, so a
`.p12` or a DER certificate survives the round trip), Credentials moved to the
top of an entry, section headings and minor labels lifted from 2.5:1 to 6.4:1
and 4.6:1 contrast, `Materialize.*` no longer duplicated in Attributes, and the
debug-build KDF override corrected to `rust-argon2` — the misnamed override was
silently ignored, which is what made a debug save take ten seconds.

## v0.14.0 — 2026-09-09

**Saving no longer overwrites another writer's changes.** `Database::save()` wrote
memory over disk unconditionally — no comparison of any kind — so with the
desktop app open and the CLI editing the same file, whichever saved last threw
the other's work away silently. That is one file with several writers: the CLI,
the app, KeePassXC, and the same database synced onto a second Mac.

`save()` now records what the file looked like when it was read and refuses to
write over a file that changed since. The desktop app checks every three
seconds while a database is open and the window visible, and again on regaining
focus, then reloads and says so — a list that stopped being true is worse than
one that jumps, and the selection survives when its entry still exists.

**Materialization describes an attachment, not an entry.** An entry holds
several — an SSH key and its `.pub`, a certificate and the key that matches it
— but there was one `Materialize.Target` per entry, with `Materialize.Source`
naming which single attachment it applied to. The settings are now keyed by the
attachment:

    Materialize.<attachment>.Target
    Materialize.<attachment>.Mode
    Materialize.<attachment>.TTL
    Materialize.<attachment>.AllowDiskBacked

One entry writes as many files as ask, each with its own mode — which matters
immediately, since a private key wants `0600` and its public half does not.
`Source` is gone: the name in the key is the attachment. The entry-level form
is removed rather than kept alongside, and an entry still carrying it is
reported as an error naming what to rename — an entry that asked for a file and
silently got none is the worst outcome available.

**`trove rename-attachment`** renames an attachment and everything that names
it: the `Materialize.<name>.*` settings follow, and `KeeAgent.settings` is
rewritten to point at the new file while keeping the lifetime, confirm and
remove-at-close it already said.

**Touch ID unlocks the desktop app.** The unlock screen offers a fingerprint
when the database has a password stored for it, and "Remember with Touch ID"
enrols after a password the database has just accepted — never from what someone
typed into a box. Cancelling returns to the password field rather than showing
an error, because cancelling is a decision.

Worth being plain about what this is: the fingerprint is a gate in the
application's own code, not a cryptographic binding, so anything that can
already read your login keychain can reach the password without a prompt. The
stronger form needs an entitlement that only a bundle carrying a provisioning
profile may claim — measured, not assumed — and will replace only the storage
layer when it lands.

**The app's bundle identifier is `com.antimatterstudios.trove`**, matching the
other applications in this account. macOS keys an app's config directory by
that identifier, so the registered-database list and settings are copied across on
first run rather than being orphaned.

## v0.13.0 — 2026-09-09

**Breaking: `TROVE_DB_PASSWORD` is now `TROVE_DATABASE_PASSWORD`.** Rename it in
your `.env.trove`. There is no fallback and no deprecation period — a secret
that answers to two names is exactly the thing that rots quietly. Nothing else
in trove says "DB": the database is a database everywhere else, `TROVE_DATABASE` is its
path, and this is that database's password.

**`--keychain` takes the password from the macOS login keychain**, managed with
`trove keychain save|forget|status`. `save` proves the password opens the database
before storing it, because an entry that does not work is worse than no entry —
it fails later and somewhere else.

It is opt-in, and it is the lowest-priority source. `--env` and
`--password-stdin` both outrank it, and it refuses outright when there is no
interactive terminal. That is not caution for its own sake: a keychain read can
raise a system dialog — the ACL trusts a particular binary, and `brew upgrade`
replaces that binary, so the "unfamiliar binary" prompt recurs — and a dialog on
a Mac nobody is sitting at is a command that never returns. On a remote session
that costs the work in flight. So the sources that cannot block always win,
giving both `--env` and `--password-stdin` is harmless (the file wins, stdin
remains if it yields nothing), and when a higher-priority source is present
trove says which one won rather than leaving it ambiguous.

There is no biometry here, and it is worth recording why. Touch ID needs
`kSecAttrAccessControl` on the data-protection keychain, which needs a
team-prefixed `keychain-access-groups` entitlement, which under Developer ID
needs a provisioning profile, which only an `.app` bundle can carry. A bare
executable claiming that entitlement is killed at exec — measured, not assumed.
Touch ID therefore belongs to `Trove.app`, and `--touchid` will be served by a
helper inside that bundle rather than by this binary.

**docs/cli-reference.md documents the `.env.trove` file properly** — where bare
`--env` looks and why, the syntax, why there is deliberately no `~/.config`
location (dotfile repositories get committed, and this file holds a database
password), the permission warning and `TROVE_ENV_STRICT`, and the
password-source order with the reason each source sits where it does.

## v0.12.0 — 2026-09-08

**One listing shape.** 0.11.0 grouped `list` by folder; in use that is not worth
it. A header per folder saves horizontal repetition and costs the property that
matters more — every line being a complete path you can grep for and paste
straight into `trove show` — and it left `list` and `search` printing the same
data two different ways. Both now print one entry per line as
`group/sub/title`, sorted by full path, with the same column saying what each
entry carries. `list` keeps a trailing count; `search` does not, since a hit
count belongs to a query rather than to a database.

**An env file anyone can read now says so.** `--env` loads a database password from
a file, and a real one was sitting at mode 0644 with nothing said about it. ssh
refuses a private key at 0644 outright and this file is worse — it opens the
whole database, not one key.

trove warns rather than refuses, because the two files do not live in the same
world. `~/.ssh` is local, owned, on a real filesystem. An env file may sit in a
synced folder — iCloud Drive does not guarantee POSIX modes survive a sync, so
0600 on one Mac can arrive 0644 on the next — or on a volume mounted
`noowners`, where the bits mean nothing at all. Refusing on that evidence would
break unlocks for a reason the user did not cause and cannot fix from there.
`TROVE_ENV_STRICT=1` opts into ssh's behaviour where the bits can be trusted.
Unix only: Windows has no comparable modes.

## v0.11.0 — 2026-09-08

**`trove list` is readable.** It led with 36 characters nobody reads, in
insertion order, with every line repeating its folder and the one attachment
name worth seeing buried under its `.pub` half and KeePassXC's settings blob:

    d45b1785-cc74-43c9-adfc-7523e4a1a0d9  Semdatex/ssh christhomas@100.101.102.187  [attachments: semdatex.id_ed25519.pub, KeeAgent.settings, semdatex.id_ed25519]

Entries are now grouped by folder and sorted naturally and case-insensitively,
with one short column saying what each carries: an SSH entry is named by its
private key, a single attachment by its name, several by a count.
`KeeAgent.settings` is never shown or counted — it is KeePassXC's per-entry
agent policy, not something anyone attached.

An SSH entry is recognised from its contents rather than a naming convention: a
private key is an attachment whose name plus `.pub` is also attached, or — when
KeePassXC left its settings blob — whichever attachment is not a public half.
That catches `00000.inpace.build.id_ed25519` and `id_ed25519.sandbox.staging`,
which no pattern would have.

The UUID moved behind `--show-id`. Nothing takes one — every command resolves
entries by title or path — so it was noise pushing the readable part rightward.
`--json` still carries it. `search` gained the same contents column but stays
flat: its results cross folders, so grouping would bury the path that says where
each hit lives.

The conformance harness was itself parsing that display format, UUID and
`[attachments: …]` marker and all. It reads `list --json` now, which is the
interface — and cannot break again the next time the human output improves.

## v0.10.0 — 2026-09-07

**`trove show --json`.** `list` and `search` already had it; `show` did not, so
anything reading one entry was parsing a display format — slicing the label off
an `Attachments:` line and splitting on commas, which breaks on the first
attachment whose name contains one. `--json` prints an object instead:
attachments as an array, custom fields as an object of values rather than a list
of names, and absent scalars as `null` so "empty" and "unset" are
distinguishable. Protected values keep the rule the human output already has —
a password is an *absent key* unless `--show-protected`, never an empty string,
so a caller can tell "you did not ask" from "there is none".

In daemon mode custom fields come back as names mapped to `null`: the summary
RPC carries names only and each value is a separate code-gated round trip, so
populating them would mean `--json` quietly pulling every secret in an entry
across the wire. `--attr` remains the way to read one deliberately.

**Bare `--env` looks beside the database.** It meant one hardcoded relative path,
so `trove unlock ~/databases/work.kdbx --env` failed with `No such file or
directory` while `.env.trove` sat next to the database that command named — and the
error quoted a path the user never typed. It now looks in the working directory
first, so a checkout can override, then in the directory holding the database,
which is where the file belongs when a database and its settings are kept together.
With neither present the error lists every place tried. Deliberately not a
user-wide config directory: `~/.config` gets committed to dotfile repositories,
and this file holds a database password.

## v0.9.1 — 2026-09-06

**The app is called Trove.** The Dock read "TroveDesktop" — the name of the
repository that builds it, not something a person calls an application. The Dock
and Finder label an app by its bundle filename, so the display keys in
`Info.plist` could not fix this on their own: LaunchServices already held a
friendlier name while the Dock showed otherwise. `productName` is what names the
bundle, so the app is now `Trove.app`, with `CFBundleName` and the window title
agreeing with it.

The identifier stays `com.trove.desktop`, so macOS treats this as the same
application — preferences and granted permissions carry over rather than
resetting. The Homebrew cask token stays `trove-desktop`, which is what keeps it
a separate package from the `trove-cli` formula, and the CLI is still `trove`.
The macOS release asset is now `Trove_<version>_universal.dmg`.

## v0.9.0 — 2026-09-06

**Unlocking in the desktop app no longer freezes the window.** Every
`#[tauri::command]` was synchronous, so it ran on the main thread and blocked
the event loop for the whole Argon2 derivation — on a database tuned to 50 rounds
and 64 MB that is seconds of a dead window and a spinning cursor. Fifteen
commands now run off the main thread, and the unlock reports each step as it
happens rather than going dark and finishing all at once. Database creation
remains synchronous during its Argon2 derivation and can still block the
window.

**Locking is two ideas now, because one button was doing both.** *App lock*
hides the window and takes nothing back from the machine; it is what the idle
timer fires. *Data lock* removes that database's keys from the system agent and
dematerializes its files. Data lock applies to one database, so with several
open you land on the next open database rather than at a login screen — you have
finished with that database, not with the app. The old single "lock" left people
guessing which of those it meant.

**Every SSH entry carries its own agent policy.** Whether to load it at all, how
long it lives, whether the agent confirms each signature, and whether a data
lock takes it back — written to `KeeAgent.settings` in the encoding KeePassXC
reads, so the two applications agree about the same database.

**`SSH_AUTH_SOCK` is a snapshot, and trove now copes when it goes stale.** macOS
restarts its launchd ssh-agent on a fresh socket directory, and from that moment
every shell, daemon and GUI app started earlier still exports the old path.
Forwarding failed with `Connection refused` once per key, which reads as trove
being broken and left the user diagnosing a variable they never set. Trove now
probes the socket by asking for the identity list and requiring a real
`SSH_AGENT_IDENTITIES_ANSWER` — a socket file with nothing behind it proves
nothing — and if that fails it asks launchd where the agent is listening now.
Every candidate is verified the same way before a key is sent to it, so a wrong
guess costs a connection attempt rather than a leaked key.

Forwarding into the live agent is only half of it: `ssh`, `git` and `ssh-add`
read the variable for themselves, so a caller still holding the stale one cannot
reach the keys that were just forwarded. The daemon returns the socket it used
and `unlock` puts it in the session shell, or prints it beside
`export TROVE_SESSION=…` — but only when it had to correct it, so a working
environment is left exactly as it was. `TROVE_SSH_HEAL=0` switches this off for
anyone who pinned an agent deliberately and would rather see it fail than have
keys go elsewhere; `TROVE_SSH_AGENT_SOCK` names one outright.

**`--no-shell`** is an alias for `--export`: automation wants to say what it is
avoiding, and a subshell is the thing a harness has no way to exit.

The window title bar carries the database name, the forwarded-key count and their
expiry, and the build stamp. The toolbar row is gone — search sits above the
list it filters, lock state on the database chip it describes, the app controls at
the top of the detail column, and Data lock above New entry in the sidebar.

## v0.8.0 — 2026-09-05

**Unlocking in the desktop app now does what unlocking in the daemon does.** The
app held its own database and talked to nothing, so opening one gave you an entry
list and no more: no agent keys, no materialized files, nothing another
application or a terminal could see. It now forwards the database's SSH keys into
the system agent and writes `Materialize.*` entries to their targets, and
locking undoes both — files first, then keys. Per-database bookkeeping means
locking one database never retracts another's keys. Both are settings-gated, with a
settings panel and a per-entry "add this key to the system agent" toggle that
writes the same `KeeAgent.settings` KeePassXC reads. A GUI has no shell, so this
is the only route from a desktop unlock to the rest of the machine.

**KeePassXC's `KeeAgent.settings` are finally read correctly.** On a real
KeePassXC database trove served 2 SSH keys where KeePassXC served 5, and the two
that worked got in through the content-scan fallback — every key the user had
explicitly marked was skipped, silently. Three causes: the file is UTF-16 and
`str::from_utf8` *accepts* those bytes (NUL is valid UTF-8), so every tag lookup
missed; `SelectedType` is written lowercase; and the constraint tags are spelled
`...WhenAdding`, not `...WhenSigning`, so lifetime and confirm constraints never
applied. Reading now handles UTF-8 and UTF-16 (either byte order, BOM optional),
matches case-insensitively, and accepts both tag spellings. Since we read both
encodings we write both — `settings_xml_encoded` takes an `Encoding`, and the
declared `encoding=` always matches the bytes. Proven against the real
`keepassxc-cli` in both directions.

**`--env` opens a database without a prompt.** `trove unlock <database> --env` reads
`./.env.trove`; `--env <dir>` reads that directory's; `--env <file>` reads that
file. It is a general loader, not a password mechanism: every `KEY=VALUE` lands
in the environment, so `TROVE_DATABASE`, `TROVE_IDLE_TIMEOUT` and the socket paths
can live in one file, and `TROVE_DB_PASSWORD` is simply the one the unlock path
also consults. A variable already set wins, so the file supplies defaults; and
the password is used only when `--env` was passed, so an exported
`TROVE_DB_PASSWORD` can never silently unlock a database for a command that didn't
ask for one.

**macOS binaries are signed with the hardened runtime.** Not for Gatekeeper —
Homebrew tarballs aren't quarantined — but because `troved` holds the decrypted
database and your SSH keys in memory, and an ad-hoc signed binary can be attached
to by any process running as the same user. Apple's own `ssh-agent` is
SIP-protected and refuses; a Developer ID signature with the hardened runtime
and no `get-task-allow` puts `troved` in that class. Release builds sign when
the `APPLE_*` secrets are present; `scripts/sign-macos.sh` does it locally.

**Several databases unlocked at once.** `unlock` is now additive rather than
replacing whatever was open: a personal database and a work database can serve keys
simultaneously, and the SSH and GPG agents serve the union. Agents identify a key
by public blob or keygrip, so different keys simply coexist. `trove lock --database
<PATH>` drops one database and leaves the rest serving; a bare `trove lock` still
drops everything. `list`, `search` and `status` span the whole open set, and
`status` reports every unlocked database.

A title held by two open databases is refused with both database paths named rather
than resolved by guessing — returning the wrong database's secret would be worse
than an error. Materialized files are first-wins across databases: a target another
open database already owns is skipped with a warning instead of being overwritten,
since overwriting would replace data a live process is using.

**RSA OpenPGP keys work.** trove previously parsed only ed25519 and cv25519 and
silently skipped everything else — and `gpg --gen-key` defaulted to RSA until
GnuPG 2.3, so most existing PGP keys could not be used at all. RSA (OpenPGP
algorithms 1, 2 and 3) is now supported for both signing and decryption, which
covers git commit signing, artifact and distro package signing, and the
decryption path `pass`, `sops` and `git-crypt` depend on.

**The ssh-agent answers management commands.** `ssh-add -d`, `-D`, `-x` and `-X`
previously failed against trove's agent, which only answered identity listings
and signature requests. `REMOVE_IDENTITY`, `REMOVE_ALL_IDENTITIES`, `LOCK` and
`UNLOCK` are now implemented, with OpenSSH's locked semantics: a locked agent
returns an empty identity list rather than an error, refuses to sign, and keeps
its keys in memory until unlocked.

**SSH keys reach processes that never inherited the socket** *(on by default —
existing installs will start forwarding after upgrading; set `TROVE_SSH_FORWARD=0`
to keep the previous behaviour)*: unlock now also pushes
each key into whatever agent `$SSH_AUTH_SOCK` already names — the KeePassXC model —
and lock, idle-lock and shutdown ask that agent to drop them again. `SSH_AUTH_SOCK`
is inherited at fork, so exporting it in a shell never reaches an already-running
editor; this does. Per-key behaviour comes from each entry's `KeeAgent.settings`, so
it's configurable from KeePassXC itself: `RemoveAtDatabaseClose`,
`UseLifetimeConstraintWhenSigning` + `LifetimeConstraintDuration`, and
`UseConfirmConstraintWhenSigning` are all honoured. Keys with no stated lifetime
inherit trove's own auto-lock window, so a forwarded copy expires roughly when the
database would have locked anyway.

Forwarding never fails an unlock: per-key failures come back as
`ssh_forward_warnings` and `trove unlock` prints them on stderr. `TROVE_SSH_FORWARD=0`
turns it off, and it does nothing when `$SSH_AUTH_SOCK` is unset or already points at
trove. `RemoveAtDatabaseClose=false` applies only to the forwarded copy — trove's own
agent still drops every key on lock.

## v0.7.1 — 2026-07-29

**Sorted sidebar:** the desktop app's group tree now lists folders alphabetically at
every level (natural, case-insensitive) instead of in entry-insertion order.

## v0.7.0 — 2026-07-29

**Desktop app, now backed by real databases:** the Trove desktop app graduates from a
design prototype to a working KeePass manager. It opens, creates, unlocks, and locks
real `.kdbx` files; browses the group/entry tree; adds, edits, moves, and deletes
entries; and reveals and copies secrets on demand behind an auto-clearing clipboard,
locking itself after five minutes idle. Recently-opened databases are remembered, and
opening one uses the native file picker. Passwords never sit in the entry list —
strength is scored server-side and each secret is fetched only when its entry is
selected.

**App icon + system tray:** ships the Trove icon as the application and menu-bar /
tray icon, with a Show Trove / Quit Trove menu, plus a web favicon.

**Resizable three-pane layout:** drag the dividers between the sidebar, entry list,
and detail pane to resize them; double-click a divider to reset it; the widths
persist across restarts.

**Unlock-screen polish:** the locked-database chip no longer wraps its path or lets it
collide with the Change control on a long path — the directory truncates with an
ellipsis while the filename stays visible (full path on hover), and Change is now a
proper button.

**Library:** `trove-core`'s `EntrySummary` now carries `created` / `modified`
timestamps. The `trove` and `troved` CLIs are unchanged from v0.6.0.

## v0.6.0 — 2026-07-19

**Daemon visibility + reap (`trove daemons`, Unix):** a new command that scans
every runtime dir — not just the one expected control socket — and lists all
trove daemons, live or the stale remains of a crashed one, with pid/socket/
liveness. `trove daemons kill (<SOCKET> | --all)` stops a straggler: gracefully
over its control socket, escalating to a signal (`SIGTERM`→`SIGKILL`) for a
wedged daemon, and clearing stale files. This surfaces and clears orphans the
single-path `status` probe misses — a wedged daemon, or a stray from an old
build whose socket path differed and so ran alongside the current one. The
singleton daemon now stamps its pid into the lockfile so a reaper can name and
signal it (liveness still comes from the `flock`, not the pid).

**CLI↔daemon version drift warning:** the CLI now learns the running (or freshly
spawned) daemon's build version and warns on stderr when it differs from the
CLI's — so a stale sibling `troved` (e.g. left by a CLI-only `cargo build`) no
longer drives a subtly different protocol in silence. Warning-only, suppressible
with `TROVE_NO_VERSION_WARN=1`. Release builds report a plain version and match,
so it never fires on a release.

**Materialize creates missing parent directories — and never silently fails:** a
`Materialize.Target` whose parent directory doesn't exist now has that directory
created (`0700`) instead of the entry being silently dropped, and any
materialization that still can't be written surfaces a loud unlock warning
rather than a false `ok`. Directories trove created are removed again on
lock/TTL (only if empty; a pre-existing directory is never touched). The tmpfs /
`AllowDiskBacked` guarantee is unchanged.

**Docs — two accounts on one host:** guidance for the work-plus-personal case
(e.g. two GitHub accounts): a `~/.ssh/config` host alias with `IdentitiesOnly
yes` pointed at trove's agent, so only the intended key is offered per alias.

## v0.5.0 — 2026-07-04

Full `keepassxc-cli` command parity (the seven gaps in
`docs/parity-plan.md`, all proven against the real `keepassxc-cli` binary in
CI), plus beyond-parity features `keepassxc-cli` has no equivalent for. The
individual entries below are grouped by theme.

**Generic entry management (parity G1):** `add password`, `get password`,
`show` (`--attr`, `--show-protected`), `edit` (`--set`/`--unset`/
`--password-prompt`), `search`, `mkdir`, `mv`, `rm`, `rmdir` — offline and
daemon-routed, with KeePassXC recycle-bin semantics.

**Composite keys (parity G2, G7):** global `--key-file` (every KeePassXC
keyfile format) and `--yubikey <SLOT>[:SERIAL]` HMAC-SHA1 challenge-response
(behind `--features yubikey`, Linux-only for now).

**TOTP (parity G3):** `add totp` + `show --totp`, stored as KeePassXC's
`otpauth://` `otp` field; codes match keepassxc-cli in both directions.

**Generation + audit (parity G4):** `generate password`/`diceware`,
`estimate` (zxcvbn), `analyze --hibp` (offline breach check, exits 1 to gate
CI).

**Clipboard (parity G5):** `clip` with a hash-guarded detached auto-clear.

**Database ops (parity G6):** `merge` (proven equivalent to keepassxc-cli's
merge), `export xml|csv` (re-importable), `db-edit` (rekey + Argon2 retune),
`db-info`. Fixed a latent bug: entry mutations now stamp
`LastModificationTime`/`LocationChanged`, so trove edits no longer silently
lose KDBX merges in any tool.

**Beyond parity:** `exec <scope> -- cmd` (secrets scoped to one process tree,
wiped on exit — the `op run` of kdbx); `--json` on `list`/`search`/`db-info`;
`git-credential` helper; `resolve trove://…` secret references.

**Also:** `TROVE_SPAWN_TIMEOUT_SECS` knob for the daemon auto-spawn wait;
`docs/security-review-2026-07-04.md`; unpredictable `exec` temp-dir names.

**Desktop app (new):** a Tauri 2 GUI (`trove-desktop/`) that links `trove-core`
directly — a three-pane database browser that opens a `.kdbx` and reveals fields on
demand (secrets stay in the backend, never in the entry list). Brought into this
monorepo and shipped in the same release as macOS (universal), Linux
(`.deb`/AppImage) and Windows (NSIS) bundles.

### Detailed entries

- `trove git-credential <get|store|erase>` (beyond parity): a git credential
  helper backed by the database. `git config credential.helper "trove --database
  ~/v.kdbx git-credential"` — `git push` authenticates against an entry
  matched by URL host (and username when git sends one), with no plaintext
  `~/.git-credentials`. store/erase are accepted and ignored.
- `trove resolve trove://<entry>[/<field>]` (beyond parity): print one
  referenced secret (field defaults to Password), à la 1Password's `op://` —
  the primitive for config templating (`export DB=$(trove resolve …)`).
- `trove exec <SCOPE> -- cmd…` (beyond parity): run any command with secrets
  injected for exactly its lifetime — string secrets as env vars, file
  attachments materialized into a private 0700 per-run dir, everything wiped
  when the child exits, child exit code propagated. An entry's `Exec.Env`
  custom field names the variable (`Exec.Env=KUBECONFIG` on a kubeconfig
  attachment → `trove exec Infra -- bash` gives that shell a scoped,
  self-destructing kubeconfig); fallback `TROVE_<TITLE>_PASSWORD`/`_FILE`.
- `--json` on `list`, `search` and `db-info`: stable machine-readable output
  (summaries never carry secrets), making trove scriptable without text
  scraping — something keepassxc-cli has no equivalent for.
- YubiKey challenge-response unlock (keepassxc-cli parity G7), behind
  `--features yubikey`: global `--yubikey <SLOT>[:SERIAL]` composites an
  HMAC-SHA1 challenge-response with the password (and optional keyfile) —
  KeePassXC's scheme, same database unlocks there with the same device. The
  device answers a fresh challenge on every save. Validated in CI (Linux)
  through the keepass crate's software `LocalChallenge` provider — the
  identical derivation minus USB; the hardware test ships `#[ignore]`d for
  manual runs. Linux-only for now: upstream keepass pins the nusb USB
  backend, which doesn't compile on macOS.
- Database ops (keepassxc-cli parity G6), all offline-only: `trove merge`
  (KDBX-standard reconciliation of diverged copies — proven equivalent to
  keepassxc-cli's merge on the same pair; unrelated databases refuse cleanly),
  `trove export --format xml|csv` (decrypted KeePass XML that keepassxc
  imports back, CSV with KeePassXC's exact header), `trove db-edit`
  (rekey password/keyfile, Argon2 retuning), `trove db-info`. XML *import*
  stays out of scope (no public parser in the keepass crate).
- Compatibility fix surfaced by the merge work: trove edits now stamp
  `LastModificationTime` (and moves stamp `LocationChanged`) like KeePassXC
  does. Previously trove-side changes could silently lose KDBX merges in
  any tool because their timestamps never advanced.
- Clipboard (keepassxc-cli parity G5): `trove clip <entry>` copies the
  password (or `--attr NAME`, or `--totp` for the current code) and
  auto-clears after `--timeout` seconds (default 10, 0 disables) via a
  detached clearer that wipes ONLY if the clipboard still holds our value —
  the comparison travels as a SHA-256 on argv, never the secret. Works
  offline and daemon-routed; macOS/Windows/X11/Wayland via arboard.
- Generation + audit (keepassxc-cli parity G4), all purely local:
  `trove generate password` (charset policy flags, `--exclude`, `--count`),
  `trove generate diceware` (EFF large wordlist, vendored, CC BY 3.0),
  `trove estimate` (zxcvbn; reads stdin so secrets stay out of history), and
  `trove analyze --hibp <FILE>` — offline breach check that binary-searches
  the sorted pwned-passwords dump on disk (never loaded, never on the wire)
  and exits 1 when breaches are found so CI can gate on it.
- TOTP (keepassxc-cli parity G3): `trove add totp` stores an `otpauth://` URI
  in the Protected `otp` field (KeePassXC's own format — validated before
  storing, whitespace-tolerant base32 `--secret` form included);
  `trove show <entry> --totp` prints the current code (RFC 6238,
  SHA1/256/512, 6–8 digits, custom period). Daemon mode adds code-gated
  `GetTotp`/`AddTotp` RPCs — only the ephemeral code ever crosses the wire.
  Interop proven against keepassxc-cli: identical codes both directions.
  (Steam's non-standard 5-char variant is out of scope.)
- Keyfile unlock (keepassxc-cli parity G2): global `--key-file <PATH>`
  composites the keyfile with the password wherever a database is opened —
  offline commands, `init` (new database locked with the pair), and `unlock`
  (the daemon holds the bytes so its re-saves keep the composite key; the
  wire `Unlock` RPC grew an optional base64 `keyfile` field). Every format
  KeePassXC accepts. Interop proven both directions against keepassxc-cli.
- Generic entry CRUD, closing the first keepassxc-cli parity gap
  (docs/parity-plan.md): `add password` (prompt / `--secret-stdin` /
  `--generate`), `get password`, `show` (`--attr`, `--show-protected`),
  `edit` (`--set`/`--unset`/`--password-prompt`), `search`, `mkdir`, `mv`,
  `rm`, `rmdir`. All work offline (`--database`) and daemon-routed (new
  `ShowEntry`/`Search`/`GetField`/`AddPassword`/`EditEntry`/`RemoveEntry`/
  `MoveEntry`/`Mkdir`/`Rmdir` RPCs, session-gated like `add ssh`).
- `rm`/`rmdir` follow KeePassXC recycle-bin semantics: entries and groups move
  to a shared "Recycle Bin" (created on demand, `Meta/RecycleBinUUID`
  convention); a repeat remove — or `--permanent` — destroys.
- CRUD interop is proven against real `keepassxc-cli` in the conformance
  suite: trove-authored databases read back field-for-field, keepassxc-authored
  databases round-trip through every trove command, and trove-recycled entries
  appear in keepassxc's own Recycle Bin view.

## v0.4.0 — 2026-07-01

- `add file` / `add gpg` now target the database unlocked in the running daemon by
  default (gated by `TROVE_SESSION`), consistent with `add ssh`. Pass
  `--database <PATH>` to operate on a kdbx file directly (offline).
- `troved` takes a singleton `flock`, making orphaned/stale SSH- and GPG-agent
  sockets impossible.

## v0.3.0 — 2026-06-24

- `--database <PATH>` is now a global offline selector (works before or after the
  subcommand); positional database arguments dropped.
- `add ssh` requires a `<comment>` argument, recorded in `id.pub`.
- The database's top-level group is named `Root` and treated as the default group.
- KDBX 4.0 → 4.1 heal on save, daemon lifecycle management, and `ssh`/`gpg` CLI
  wrappers.
- Upgraded to `keepass 0.13.10` (KeePassXC-readable databases) with a cross-tool
  conformance suite and session-code provisioning.
- Windows support (named-pipe IPC) and the cross-platform release pipeline.
- Installed the github-guard git hooks.

## v0.2.0 — 2026-06-22

- `KeeAgent.settings` export, nested group support, daemon auto-spawn, RSA PEM
  import, and an idle-lock fix.
- Added the Install section (Homebrew + cargo) to the README.

## v0.1.0 — 2026-05-08

Initial tagged release: kdbx-compatible database (`trove-core`), the `trove` CLI
and `troved` headless daemon with a line-JSON control socket, in-memory SSH and
GPG agents, real KDBX `<Binary>` attachments, file materialization (the founding
feature), idle-lock, and the daemon-aware CLI. The granular history is below.

## Pre-1.0 development milestones

Fine-grained feature log from before the tagged-release cadence (oldest first):

- **v0.0.1** — kdbx database read/write ([crates/trove-core/src/lib.rs](crates/trove-core/src/lib.rs)), `trove` CLI scaffold (`init`, `list`, `add ssh`, `get ssh`), `troved` headless daemon with the line-JSON control socket, end-to-end SSH-key roundtrip.
- **v0.0.2** — SSH agent listener serving ed25519 keys over `SSH_AUTH_SOCK`. Keys live only in daemon memory; cleared on lock.
- **v0.0.3** — SSH agent algorithm coverage extended: RSA (>= 2048 bits, signs with rsa-sha2-256 / rsa-sha2-512 per RFC 8332), ECDSA P-256, ECDSA P-384.
- **v0.0.4** — GPG agent listener speaking the Assuan protocol; ed25519 OpenPGP signing works against `git commit -S`. Hand-rolled OpenPGP packet parser ([crates/troved/src/gpg_agent/keys.rs](crates/troved/src/gpg_agent/keys.rs)) avoids pulling in `rpgp`.
- **v0.0.5** — GPG `PKDECRYPT` for ECDH-on-Curve25519: AES-128/192/256 KW unwrap of the wrapped session key against gpg 2.5.x. RSA / NIST-curve / Ed448 still out of scope.
- **v0.0.6** — Real KDBX `<Binary>` attachments via a vendored fork of `keepass` 0.7.33 (since retired in v0.0.14); legacy `_SDPM_BIN_*` string-field fallback kept for read-compat with v0.0.1–v0.0.5 databases (also retired in v0.0.14).
- **v0.0.7** — File materialization (the founding feature): `trove add file`, `Materialize.{Source,Target,Mode,TTL,AllowDiskBacked}` custom-field schema, in-process `trove materialize`, daemon-driven materialize-on-unlock + wipe-on-lock with optional TTL. Linux: refuses non-tmpfs targets unless `AllowDiskBacked=true`. macOS: soft allowlist (`/tmp`, `/private/tmp`, `$XDG_RUNTIME_DIR`) — APFS provides no real tmpfs, so this is a hint, not a guarantee.
- **v0.0.8** — Idle-lock. `IdleTracker` with a tokio driver task ([crates/troved/src/idle.rs](crates/troved/src/idle.rs)); auto-locks after configurable inactivity (default 900s). Activity = any control RPC except `ping`, any SSH agent message, any GPG Assuan command. New `set-idle-timeout` / `get-idle-timeout` RPCs and `TROVE_IDLE_TIMEOUT` env var.
- **v0.0.9** — GitHub Actions CI (`.github/workflows/ci.yml`): test matrix on Linux + macOS, clippy with `-D warnings`, fmt check, cargo-audit, MSRV check at Rust 1.75. Repo run through `cargo fmt --all`.
- **v0.0.10** — Documentation: README quickstart + [docs/architecture.md](docs/architecture.md) + [docs/threat-model.md](docs/threat-model.md) + [docs/cli-reference.md](docs/cli-reference.md).
- **v0.0.11** — Fuzz harnesses for the SSH agent wire decoder and Assuan line parser ([crates/troved/fuzz/](crates/troved/fuzz/), nightly-only) plus proptest property tests on stable. ~4.3M libfuzzer iterations on this machine, 0 crashes.
- **v0.0.12** — Clean-room kdbx spec test suite: round-trip matrix, malformed-input rejection, keyfile formats, binary pool, cross-tool (`keepassxc-cli`) interop. Programmatically generated fixtures from a seeded RNG; no GPL imports. Originally lived under `vendor/keepass/tests/`; relocated to [crates/keepass-spec-tests](crates/keepass-spec-tests/) in v0.0.14.
- **v0.0.13** — Daemon-aware CLI: `trove unlock`, `trove lock`, `trove status`, `trove idle set/get`, `trove materialize-status`. Replaces the `printf '{...}' | nc -U` incantations from v0.0.8 with proper subcommands.
- **v0.0.14** — Migrated off the vendored `keepass` 0.7.33 fork to the published `keepass = "0.12.5"`. Upstream's PR #294 already restructured attachments as first-class Database-owned objects with `EntryMut::add_attachment(name, Value::Unprotected(bytes))`, which is what our 3 patches were trying to enable. Local fork retired; legacy `_SDPM_BIN_*` migration code retired (no production v0.0.1–v0.0.5 databases exist).
