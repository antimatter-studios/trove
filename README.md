# trove

A KeePassXC-compatible password manager that does the things upstream won't. **100% `.kdbx` format compatibility** is non-negotiable — you can open the same database in KeePassXC, KeePassDX, Strongbox, or KeePass2 without losing data. We only extend; we never break.

## Founding idea

Treat the database as more than passwords. Entries can carry **files** (kubeconfig, SSH keys, GPG keys, `.env`, TLS certs, signing keys) that **materialize to disk on unlock and are wiped on lock** — opt-in per entry, with a clear acknowledgement of the on-disk-exposure risk. Linux verifies tmpfs by default; macOS uses a soft path allowlist, and Windows does not enforce a memory-backed destination. Wiping is best effort on disk-backed filesystems. The database becomes the source of truth for "the secrets a developer machine needs to function."

## Install

### macOS / Linuxbrew (via Homebrew)

```sh
brew install antimatter-studios/tap/trove-cli
```

That installs prebuilt `trove` + `troved` binaries from the [antimatter-studios/homebrew-tap](https://github.com/antimatter-studios/homebrew-tap) tap (macOS arm64/x86_64, Linux arm64/x86_64). The binaries are built and released by trove's own [release pipeline](.github/workflows/release.yml) — the tap just references them, so installs are a download, not a multi-minute compile.

macOS CLI binaries use Developer ID signing and the hardened runtime when the
release signing certificate is configured. A release without that certificate
continues with unsigned CLI binaries.

On macOS you can also install the desktop GUI as a cask, which pulls in the CLI:

```sh
brew install --cask antimatter-studios/tap/trove-desktop
```

### Windows

Native Windows is **experimental**: it builds in CI, but hasn't been run on a real Windows machine yet (see [docs/stability.md](docs/stability.md#platforms)). Native Windows and WSL2 are two independent worlds — install trove in whichever shell you actually use:

- **Native (PowerShell / cmd)** — via [Scoop](https://scoop.sh):

  ```powershell
  scoop bucket add antimatter-studios https://github.com/antimatter-studios/scoop-bucket
  scoop install trove
  ```

  That puts native `trove` + `troved` on your PATH. The native build uses Windows **named pipes** instead of Unix-domain sockets for its control, ssh-agent and gpg-agent channels, so Windows OpenSSH (and git configured to use it) can use trove's SSH agent. troved serves `\\.\pipe\openssh-ssh-agent` when it's free, which OpenSSH finds with no configuration; otherwise set `SSH_AUTH_SOCK` to what `trove ssh-agent socket` prints. Git for Windows' bundled ssh can't reach a named-pipe agent; point git at the system ssh with `git config --global core.sshCommand C:/Windows/System32/OpenSSH/ssh.exe`. See [docs/windows.md](docs/windows.md). You can also just download `trove-<version>-windows-x86_64.zip` from [Releases](https://github.com/antimatter-studios/trove/releases). (Homebrew is Unix-only, so there's no `brew` path on native Windows.)
- **WSL2** — run the Linux build inside WSL2 (a real Linux environment): install via Linuxbrew exactly as above, or grab a `linux-*` tarball. Inside WSL everything works as on Linux; bridging the agent to native-Windows clients needs a socket→named-pipe relay such as [npiperelay](https://github.com/jstarks/npiperelay).

The **Trove Desktop** GUI is self-contained — it reads kdbx files directly (embeds `trove-core`), so you don't need the CLI just to browse a database. Install the CLI when you want your secrets brokered to ssh / git / gpg.

### From source (cargo)

```sh
git clone https://github.com/antimatter-studios/trove
cd trove
cargo install --path crates/trove-cli
cargo install --path crates/troved
```

Both commands install into `~/.cargo/bin/` (or `$CARGO_INSTALL_ROOT` if set). Make sure that's on `$PATH`.

### From source (development build)

```sh
git clone https://github.com/antimatter-studios/trove
cd trove
cargo build --release
# Binaries land at ./target/release/trove and ./target/release/troved.
# Run from there directly, or copy / symlink onto PATH.
```

If you use the Chore task runner, [`chores.yml`](chores.yml) provides `chore build`,
`chore build:release`, `chore test`, and `chore desktop`. With `cargo-sweep` installed,
Chore starts a guarded background cleanup after each task (including failed tasks); it
removes Cargo artifacts older than seven days by default. Set `TROVE_SWEEP_DAYS` to change
that age. This hook runs only for Chore commands; direct Cargo, IDE, and CI builds do not
trigger it.

## Quickstart

Linux + macOS. The daemon (`troved`) is the long-running process; `trove` is a thin CLI client.

### 1. Create a database and stash some secrets

The global `--database <PATH>` flag selects **offline mode**: the command opens
that kdbx file directly, no daemon and no session — what scripts and agents
want. It works before or after the subcommand. Omit it and the database commands
(`add`, `get`, `show`, `edit`, `search`, `rm`, `mv`, `mkdir`, `rmdir`,
`generate ssh`, `list`) instead talk to the running daemon, gated by the
`TROVE_SESSION` code (see step 2). Only `init` and `materialize` are
offline-only.

```sh
# Create a fresh kdbx file. Prompts twice for the master password.
trove --database my-database.kdbx init

# Store an SSH private key, addressed by entry path (`group/sub/title`; groups
# auto-created). The key goes into a real KDBX <Binary> attachment named `id`
# and the derived public key into `id.pub`, so KeePassXC can read it too. The
# trailing comment (usually an email) is the label recorded in `id.pub`.
trove --database my-database.kdbx add ssh github.com ~/.ssh/id_ed25519 you@example.com
# …or mint one in-tool, no ssh-keygen needed:
trove --database my-database.kdbx generate ssh github.com

# Store a GPG secret-key export (binary, NOT armored). A passphrase-protected
# export stays protected on disk; trove asks for the passphrase and stores the
# key decrypted inside the database.
gpg --export-secret-keys --output /tmp/sec.gpg <KEYID>
trove --database my-database.kdbx add gpg git-signing --key /tmp/sec.gpg
rm /tmp/sec.gpg

# Stash a config file and tag it for materialization on unlock. The default
# AllowDiskBacked=false means troved will refuse to write to a non-tmpfs path
# (Linux) / non-ephemeral path (macOS soft-allowlist).
trove --database my-database.kdbx add file kubeconfig-prod \
    --src ./kubeconfig --target /tmp/kubeconfig --mode 0600

# Plain password entries — full KeePassXC-style CRUD:
trove --database my-database.kdbx add password Web/github --username alice --generate
trove --database my-database.kdbx show Web/github          # password stays masked
trove --database my-database.kdbx get password Web/github  # script primitive
trove --database my-database.kdbx edit Web/github --set Env=prod
trove --database my-database.kdbx search github
trove --database my-database.kdbx search --tag work     # entry or group tag
trove --database my-database.kdbx rm Web/github            # → shared Recycle Bin

# Inspect what's in the database (offline — reads the file directly).
trove --database my-database.kdbx list

# Read a secret back without a daemon (password via stdin for scripts):
trove --database my-database.kdbx --password-stdin get ssh github.com --out ./id
```

### 2. Run the daemon

```sh
troved &
# stderr will print:
#   listening on $XDG_RUNTIME_DIR/trove.sock     (control)
#   ssh-agent listening on .../trove-ssh.sock    (SSH agent)
#   gpg-agent listening on .../trove-gpg.sock    (GPG Assuan)
#   idle-lock timeout: 900 seconds
```

You rarely need to start it by hand: any `trove` command that needs the daemon
starts one, and it exits once the last database is locked. To have it running from
login instead, so `ssh` and `git` find the agent sockets before you've run a
`trove` command, install it as a service. It runs `troved --resident`, which stays
up across locks, and is restarted if it dies:

```sh
brew services start trove    # Homebrew, macOS or Linux
```

Without Homebrew, use the launchd agent or systemd user unit in
[`packaging/`](packaging/); each file says how to install it. Neither touches
gpg's socket.

The daemon also responds to `TROVE_IDLE_TIMEOUT` (env var, seconds; `0` disables auto-lock), `TROVE_SOCK` / `TROVE_SSH_SOCK` / `TROVE_GPG_SOCK` (override socket paths), and `TROVE_SSH_FORWARD=0` (see below).

If something doesn't work, `trove doctor` checks the daemon, where
`SSH_AUTH_SOCK` and gpg point, and the database file, and says what to fix.

### 3. Wire up the SSH agent

```sh
export SSH_AUTH_SOCK="$(trove ssh-agent socket)"

# Unlock the database — keys move into daemon memory, no extra config needed.
# Prompts for the master password; populates SSH keys, GPG keys, and the
# materialization plan in one shot.
trove unlock my-database.kdbx

ssh-add -L          # should list every ed25519/RSA-3072+/ECDSA key in the database
ssh github.com      # signs against the daemon
```

If the database contains more keys than a server's authentication-attempt limit
allows, tag the entries you want for a particular workflow and unlock with a
filter:

```sh
trove edit gitlab-deploy --tag gitlab
trove unlock my-database.kdbx --filter=gitlab
```

`--filter` matches KeePass-native tags on entries or any containing group
(case-insensitively). Only matching entries are exposed through the SSH/GPG
agents and unlock-time materialization; the database itself remains unlocked for
the normal session-gated commands. Use `trove group list` and `trove group edit`
to inspect and edit group tags. Without a filter, all entries continue to be
exposed as before.

Exporting `SSH_AUTH_SOCK` only reaches processes started afterwards, so unlock *also* pushes the keys into whatever agent `$SSH_AUTH_SOCK` already named — the KeePassXC model — and lock asks that agent to drop them again. That's what makes an already-running editor able to push. Per-key behaviour (removal at lock, lifetime and confirm constraints) comes from each entry's `KeeAgent.settings` and is editable in KeePassXC itself; `TROVE_SSH_FORWARD=0` turns the whole thing off. The trade: the private bytes leave the daemon, so lock can only *ask* for them back. `IdentityAgent "$(trove ssh-agent socket)"` in `~/.ssh/config` solves the same reachability problem with nothing leaving troved — see [docs/macos.md](docs/macos.md).

For scripted use, `trove --password-stdin unlock my-database.kdbx` reads the password from stdin instead of prompting. The control protocol is also available raw over the Unix socket if you need to drive the daemon from a non-Rust client; see [docs/cli-reference.md](docs/cli-reference.md).

### 4. Wire up the GPG agent

```sh
# Point gpg(1) at our socket. gpg insists on a fixed path under $GNUPGHOME.
ln -sf "$(trove gpg-agent socket)" "$(gpgconf --list-dirs agent-socket)"

# gpg only signs with keys it knows. After `unlock` (above), put the public
# half of each database GPG key into your keyring (once per key):
trove gpg-agent import

# git commit -S now works against an ed25519 or RSA OpenPGP key.
git commit -S -m "signed with troved"
```

### 5. Materialize a file

The `unlock` RPC also runs every entry's materialization plan. With the `kubeconfig-prod` entry from step 1, after `unlock`:

```sh
ls -l /tmp/kubeconfig
# -rw-------  1 you  you  1234 ... /tmp/kubeconfig
KUBECONFIG=/tmp/kubeconfig kubectl get pods
```

Inspect what the daemon currently has on disk:

```sh
trove materialize-status
# kubeconfig-prod  /tmp/kubeconfig  ttl=none  exists=true  backing=disk
```

`backing=memory` only on a Linux tmpfs. macOS has none, so a materialized file
there is on disk even under `/tmp`, and the wipe on lock is best effort.

`trove status` gives a fuller summary (database path, idle remaining, key counts). For testing without the daemon, `trove --database my-database.kdbx materialize` runs the same plan in-process and wipes everything on Ctrl-C.

### 6. Lock

```sh
# Manual lock — wipes materialized files, drops database + SSH/GPG keys from memory.
trove lock

# `unlock` is additive: unlock a second database and both serve at once, with the
# agents holding the union of their keys. `--database` then locks just one and
# leaves the rest serving (see docs/multi-database.md).
trove unlock work-database.kdbx
trove lock --database work-database.kdbx

# Or do nothing — the daemon auto-locks after TROVE_IDLE_TIMEOUT seconds of
# no activity (default 900s). Activity = any control-RPC except `ping`,
# any SSH agent message, any GPG Assuan command.
# Adjust the timeout: `trove idle set 300` (5 minutes) or `trove idle set 0` to
# disable. Inspect with `trove idle get`.
```

Where `trove status` reports only the daemon on the expected socket, `trove
daemons` (Unix) scans every runtime dir and lists **all** trove daemons — live or
stale leftovers from a crash — so a stray from an old build or a wedged process
is visible instead of silently blocking `unlock`. `trove daemons kill --all`
stops them: gracefully over the control socket, escalating to a signal for a
wedged one, and clearing stale files.

See [docs/stability.md](docs/stability.md) for what the 1.0 stability promise covers and how things are deprecated, [docs/cli-reference.md](docs/cli-reference.md) for the full command + RPC surface, [docs/architecture.md](docs/architecture.md) for how the pieces fit together, [docs/threat-model.md](docs/threat-model.md) for what this defends against, and [docs/macos.md](docs/macos.md) / [docs/windows.md](docs/windows.md) for how agent integration differs per platform. The kdbx-format test suite (round-trip matrix, malformed-input rejection, keyfile formats, binary pool) lives at [crates/keepass-spec-tests/tests/](crates/keepass-spec-tests/tests/), is regenerated programmatically from a seeded RNG on every run, and exercises the published `keepass` crates (0.12.5, 0.13.13, 0.17.0), `keepassxc-cli` and pykeepass directly with no trove-core involvement; the test crate is deliberately **excluded** from the workspace (it pins EOL `keepass` producers to test cross-version compatibility, and those drag in advisories the app's graph shouldn't carry), so `cargo test --workspace` does **not** run it — use `cargo test --manifest-path crates/keepass-spec-tests/Cargo.toml`. The `interop_*` tests there are oracle-mandatory: they fail rather than skip when `keepassxc-cli` is missing (and pykeepass, with `TROVE_REQUIRE_PYKEEPASS=1` as in CI). KeePassDX and KeePass2 are checked by hand: [docs/interop-checklist.md](docs/interop-checklist.md).

## Shipped

The [CHANGELOG](CHANGELOG.md) has the detail; in short:

- **KeePassXC compatibility.** Full `keepassxc-cli` command parity since
  v0.5.0, each command proven against the real `keepassxc-cli` in CI (see
  [docs/parity-plan.md](docs/parity-plan.md)): entry CRUD, key files and
  YubiKey challenge-response, TOTP, password generation and audit, clipboard
  with auto-clear, `merge`, `export`, `db-edit`, `db-info`. Native KDBX tags,
  favorites and entry history are kept the way KeePassXC keeps them.
- **SSH agent.** Keys never touch disk. Per-entry agent policy, private agent
  sockets holding only the keys you choose (`ssh-agent empty`/`add`/`close`),
  key choice by the server's host key, `ssh-add -d/-D/-x/-X`, and forwarding
  into an agent that is already running.
- **GPG agent.** `git commit -S` and `gpg --decrypt` with ed25519/cv25519 and
  RSA OpenPGP keys from the database.
- **File materialization.** Attachments written to a target path on unlock and
  wiped on lock, and `trove exec <scope> -- cmd` for secrets that live only as
  long as one process tree (the `op run` of kdbx).
- **Headless daemon.** `troved` auto-spawns and serves the CLI, the agents and
  the desktop app. Several databases can be unlocked at once, filtered by tag, with
  passwords from `.env.trove.yaml` or the macOS keychain.
- **Sync.** `trove sync` does a two-way sync with another copy of the database,
  and saves merge other writers' changes instead of overwriting them.
- **Scripting.** `--json` on read and status commands, `describe` for agents,
  a `git-credential` helper, and `resolve trove://…` secret references.
- **Desktop app.** One Tauri app for macOS, Linux and Windows, with Touch ID
  unlock, attachments and drag and drop.
- **Platforms.** macOS and Linux; native Windows builds with named-pipe IPC
  are experimental ([docs/windows.md](docs/windows.md)).

## Roadmap

What's next is tracked in the
[issue tracker](https://github.com/antimatter-studios/trove/issues). The
bigger ideas, grouped:

- **Secrets on disk and in processes:** read-only FUSE mount (#276), config
  templates that reference other entries (#275), per-shell env injection with
  `trove env` (#282), exec through the unlocked daemon (#281), memory-backed
  targets on macOS (#273).
- **Sync and multi-device:** delta sync (#230), an opt-in self-hosted sync
  server (#236).
- **Sharing and teams:** member identity keys (#231), sealed fields with group
  keys (#232), per-entry permissions for company databases (#233), sending one
  entry to a person (#235), admin audit review (#327), SSO/OIDC unlock (#286).
- **Automation:** a documented, versioned RPC API for scripts (#309), a browser
  native-messaging host without the GUI (#289).
- **Passkeys, one-time codes, hardware:** passkeys in KeePassXC's format
  (#310), HOTP, Steam and Yandex codes (#311), FIDO2 as a primary unlock factor
  (#312).
- **Extensibility:** a sandboxed plugin host (#288), custom entry types (#292).
- **Audit and health:** scheduled breach checks and a health report (#284),
  cross-entry analytics (#285).
- **Mobile:** materialization metadata that KeePassDX and Strongbox can adopt
  (#290). There will be no first-party mobile app ([docs/scope.md](docs/scope.md)).
- **Quality of life:** history UI with global undo (#287), large attachments
  stored out of band (#247), lossless 1Password and Bitwarden import/export
  (#291), Secret Service on Linux (#293).

## Upstream's reasoning, evaluated

For each upstream rejection, is the justification valid? Are we right to ignore it, or are we about to do something stupid?

### Plugin system — *upstream right on the danger, wrong on the conclusion*

> "Plugins are inherently dangerous… known vulnerabilities that have never been (and probably never will be) fixed." — [FAQ](https://keepassxc.org/docs/)

**Valid concern.** KeePass2 plugins run as in-process native code with full access to the decrypted database. That genuinely is a footgun, and the historical record of unmaintained, vulnerable KeePass2 plugins is real.

**But the conclusion ("never") is lazy.** "Plugins are dangerous *the way KeePass2 does them*" is not the same as "plugins are dangerous." A WASM sandbox with capability-scoped APIs (read this entry, write to this path, talk to this host) is a fundamentally different threat model. Browsers, Figma, Zellij, Envoy, and 1Password's own integrations all show sandboxed extensibility working in practice. Refusing to engage with the sandboxed-plugin design is a maintenance-cost decision dressed up as a security decision.

**Our stance:** ship plugins, but only sandboxed and capability-scoped (#288). Treat upstream's warning as a spec for what to avoid, not a reason to avoid the feature.

### Built-in cloud sync — *upstream mostly right*

> "We prefer this approach, because it is simple, not tied to a specific cloud provider and keeps the complexity of our code low." — [FAQ](https://keepassxc.org/docs/)

**Largely valid.** OAuth integrations to Dropbox/GDrive/OneDrive each carry their own auth flows, token refresh, rate-limit quirks, and breakage cycles. "Drop the file in your synced folder" works, doesn't need our code, and doesn't tie users to providers we picked.

**What upstream misses:** the gaps that BYO-sync *cannot* fix — visual 3-way merge, conflict UI, multi-client lock coordination, delta sync for large databases. These are protocol/UX problems, not adapter problems.

**Our stance:** don't build OAuth adapters. *Do* build a sync engine that handles conflicts, deltas, and multi-client awareness on top of any backing store (filesystem, WebDAV, S3, our own server). Adapters are commodity; the merge UX is the actual value.

### Per-user keys / shared database — *upstream technically right, but solving the wrong problem*

> "This is not how encryption works." / "Honestly I have near zero appetite for this scheme…" — droidmonkey, [#3597](https://github.com/keepassxreboot/keepassxc/discussions/3597)

**Technically valid.** kdbx rotates the master seed on every save. Layering per-user keys *inside* the kdbx envelope would be a non-standard format change and would break compatibility with every other kdbx client. droidmonkey is correct to refuse that.

**But the user need isn't "modify kdbx." It's "let two people share a database without sharing one password."** That's solvable with a sidecar: an encrypted key-bundle file (per-user public-key wraps of the database key) sitting next to the kdbx. The kdbx itself stays standard; the bundle is our extension. Other clients still open the file with the shared key as today.

**Our stance:** don't touch kdbx internals. Build per-user access as a sidecar (`database.kdbx` + `database.access`). Upstream's refusal to bend kdbx is correct; their conclusion that the feature can't exist is wrong.

### "We are an individual password manager" — *valid scope, not a valid technical objection*

> "We are an individual password manager." — droidmonkey, [#9526](https://github.com/keepassxreboot/keepassxc/discussions/9526)

**Valid as scope.** A maintainer choosing what their project is *for* is legitimate. Building team features (RBAC, audit, admin console) is a different product with different testing, threat modeling, and support burden.

**It's a scope statement, not an argument the feature is bad.** The need is real (every team using KeePassXC reinvents this awkwardly). Treating it as out-of-scope upstream and as in-scope downstream is exactly what forks are for.

**Our stance:** team features are explicitly in scope here. They live behind a flag so individual users aren't paying complexity tax for them.

### Mobile = full rewrite — *upstream right; we should not do this either*

> "Porting it properly to mobile platforms would require a full rewrite." — [FAQ](https://keepassxc.org/docs/)

**Valid.** KeePassXC is C++/Qt. iOS forbids JIT and has a hostile App Store review process; Android wants Kotlin/JNI. KeePassDX (Android, Kotlin) and Strongbox (iOS, Swift) already exist and are good. Building a third mobile app would be a multi-year project that duplicates work.

**Our stance:** no first-party mobile app. Instead, define a sidecar/protocol spec that KeePassDX and Strongbox can adopt for file-materialization metadata, so phones at minimum *don't lose* the data and *can* render the file types they understand (e.g. download attachments to a sandboxed location). Materialization-to-system-paths is a desktop concept; phones get a degraded but coherent experience.

### Headless daemon — *upstream's "modify the code" is a non-answer*

> "Likely not possible unless you modify the code." — droidmonkey, [#12764](https://github.com/keepassxreboot/keepassxc/discussions/12764)

**Not a real technical reason.** The browser-extension proxy talks to the GUI app over native messaging because that's how it was built — not because cryptographically or architecturally it must. A headless daemon serving the same native-messaging protocol is straightforward. droidmonkey's answer is a maintenance-scope reply, not an architectural objection.

**Our stance:** headless mode from day one. The CLI/daemon is the primary surface; the GUI is one of several clients of it. Shipped; the browser host without the GUI is #289.

### Cloud sync server (Vaultwarden-shape) — *no upstream argument; defaults to scope*

No explicit upstream rejection, but the "keep complexity low / not tied to a provider" line from the cloud-sync FAQ implicitly applies.

**Our stance:** optional, opt-in self-hosted server (#236). Never required. The database file always works without it. Server adds: presence/lock coordination, delta sync, per-user-key bundle distribution, audit log storage. Not OAuth, not a "cloud."

### `op run` / FUSE / SSO-OIDC / FIDO2-primary — *no upstream rejection; just nobody's done it*

These are tagged *(upstream silent)* — open issues with no maintainer push-back. Not philosophical objections, just unstaffed. Our judgement: implement on merit, no controversy here.

### Where upstream is *more right than we are giving them credit for*

Worth flagging risks to ourselves:

- **Plugins**, even sandboxed, expand the attack surface. Capability scoping, signed plugins, and a default-off posture are non-negotiable.
- **Self-hosted server** is a new piece of always-on attack surface. Optional, never required, end-to-end encrypted (server sees ciphertext only).

If we can't articulate why our mitigation is materially better than "don't do it," upstream's "don't do it" wins by default.

### Why file materialization is *less* dangerous than the status quo

It's tempting to argue file materialization weakens the "encrypted at rest" guarantee. That argument doesn't survive contact with how developers actually work.

**The status quo is plaintext-on-disk forever.** `~/.kube/config`, `~/.ssh/id_ed25519`, `~/.aws/credentials`, `~/.gnupg/`, every `.env` file, kubeconfigs for clusters the developer hasn't touched in two years — these sit unencrypted on every developer machine, often syncing to backups, often readable by every process running as that user, often surviving long after the credential should have been rotated. Nobody encrypts them because the friction of decrypt-on-use is too high to bother.

**Time-bounded materialization is a strict reduction.** A secret that exists on disk for 2 minutes during active use, then is wiped, leaks less than the same secret sitting in `~/.config/` for 18 months. Lock-on-idle, lock-on-screensaver, and lock-on-disconnect collapse the exposure window further. The threat-model comparison is not "encrypted database vs. plaintext file." It's "plaintext file forever vs. plaintext file briefly, with a real chance the developer rotates it because rotation is now cheap."

**Residual concerns and their mitigations:**

- *Swap and hibernation* — Linux materialization refuses disk-backed paths by default; macOS has only a soft path allowlist, and Windows has no backing-store enforcement. `trove exec` uses the OS temp directory and does not verify its backing store. Prefer a known memory-backed path where available.
- *Crash dumps and journals* — same: prefer locations the OS doesn't snapshot.
- *Forgotten unlock sessions* — aggressive auto-lock (idle, lid-close, network event), and materialization TTL independent of database lock state.
- *Backup tooling capturing the materialized path* — document which paths are unsafe (e.g. `~/Documents` on macOS with iCloud); ship sane defaults.
- *Process-readable while live* — unavoidable while the process is using it, same as today. Per-entry filesystem ACLs narrow the audience.

**The honest pitch:** we're not weakening the encrypted-at-rest model. We're attacking the much larger problem that developers' real secrets are *not* encrypted at rest today, because no tool made it cheap enough to be.

## Principles

1. **kdbx compatibility is sacred.** Extensions live in custom fields, custom data, or sidecar files — never in format-breaking changes.
2. **Local-first.** Sync and server features are optional; the app works fully offline.
3. **Explicit risk acknowledgement** for anything that puts secrets on disk, in env vars, or on the network.
4. **Sandbox plugins.** No "run arbitrary code as the password manager" footguns.
5. **Open formats for sidecars.** If we store something outside kdbx, the format is documented and inspectable.
6. **Headless first.** GUI is a client of the daemon, not the other way around.

## Status

Early but real — the headless-daemon path works end-to-end on Linux and macOS (Windows is experimental) for SSH, GPG, and file materialization against a KeePassXC-compatible kdbx. What trove deliberately doesn't take on is in [docs/scope.md](docs/scope.md).

## Changelog

Most recent releases; the full history and the pre-1.0 development milestones live in [CHANGELOG.md](CHANGELOG.md).

### v0.29.0
Entries without a one-time password can add one from the desktop app by pasting an `otpauth://` link or choosing a QR image, with a preview before saving. Release builds show their build number in the title bar, e.g. `0.29.0 (3)` on TestFlight, and biometric unlock comes to the iPhone with Face ID or Touch ID, reopening the last database on launch. The iPhone app icon matches the desktop app, and CI auto-merges ready same-repository PRs once the required checks pass.

### v0.28.1
The iPhone app shows the Trove icon and can open a database picked in the Files app; creating a database there also works. The `trove-core` crate builds for crates.io again, and CI's deny checks no longer depend on Docker Hub.

### v0.28.0
The desktop app shows live TOTP codes on entries, with a countdown and a copy button, and imports them from QR images or `otpauth://` links, Steam included. "Vault" is renamed to "database", and linked databases — copies sharing a link UUID — are grouped in the desktop app, whose Database Sync view compares them and copies chosen entries between them. Trove's iPhone app builds, signs and passes CI on Linux, and a `vX.Y.Z` tag releases it to TestFlight. Editing an entry keeps fields' Protected flags, leaves passkey attributes alone, and materialize paths expand `$HOME`.

### v0.27.1
No changes to trove's behaviour: this release restores the scheduled fuzz run and the KeePassXC 2.8 interoperability tests; otherwise v0.27.0.

### v0.27.0
Database passwords in `.env.trove.yaml` can be selected by path suffix: `homelab/docs/work.kdbx` overrides `work.kdbx` for matching paths, with the longest whole-component match winning. Existing filename keys remain compatible. SSH cryptography dependencies are updated for the `crypto-bigint` and `ctutils` timing advisories.

### v0.26.1
Release assets carry build-provenance attestations, so the Homebrew tap can ship them; otherwise v0.26.0.

### v0.26.0
Capability settings documents: `EnvAgent.settings`, `Materialize.settings` and `GpgAgent.settings` say what `trove exec` exports, which files are written and which GPG keys are served, with folder defaults that never grant; no document means off. New `trove env-agent`, `trove materialize add`, `trove gpg-agent enable`, `trove settings`, desktop panels for all of it, Touch ID approval for items marked `confirm`, and `export="shell"` variables set by `trove unlock --export`. `--env` reads `.env.trove.yaml` (passwords under `databases:`, settings under `environment:`); the old `.env.trove` formats are refused with directions to convert. `trove exec` maps several variables per entry and runs against the unlocked daemon. SSH keys load passphrase-protected, from PuTTY `.ppk` and as P-521, and `import-ssh` bootstraps a database from `~/.ssh`. New `trove doctor`, `trove health` and `analyze --reuse/--weak/--age/--expired`; `troved --resident` with service units; entry expiry and icons.

### v0.25.0
`trove sync <OTHER>` syncs the database two ways with another copy of it, and saving no longer refuses when another writer changed the file: their changes are merged in. Attachment fixes: removing one no longer mixes up the others, and edits, deletes and `trove merge` handle them correctly. One ssh-keygen ECDSA key in 256 that failed to load now loads. The 1.0 stability promise is written down, `--json` shapes are pinned, `trove-core`'s API is settled for semver, and macOS release artifacts are notarized.

### v0.24.0
Drag and drop in the desktop sidebar: reorder folders or move them into another, and drag entries from the list onto a folder. Dragging moves, Option (Ctrl on Windows/Linux) copies, and the carried card turns green or red for whether the drop is taken. Text is selectable only where it is worth copying, and right click no longer opens the webview's page menu. Edits made in trove now keep the replaced value as entry history, as KeePassXC does.

### v0.23.0
`trove ssh-agent close [SOCKET]` closes one private socket from `trove ssh-agent empty` (`$SSH_AUTH_SOCK` by default) and leaves the rest alone, so a script run repeatedly against an unlocked database no longer reaches the 32-socket limit. `trove ssh-agent sockets` lists the open private sockets and the keys on each.

### v0.21.1
Chore tasks can run a guarded background cleanup of stale Cargo artifacts; GitHub Actions are pinned to commit SHAs and updated weekly by Dependabot.
