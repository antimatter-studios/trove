# Publishing `trove-core` to crates.io

Only the library crate, `trove-core`, is published to crates.io. The binaries
(`trove-cli`, `troved`) ship as GitHub Release artifacts via `release.yml` and
are not on crates.io.

Ongoing publishing is automated: pushing a `vX.Y.Z` tag runs
[`.github/workflows/release.yml`](../.github/workflows/release.yml), whose
`publish-crate` job publishes `trove-core` using crates.io **Trusted
Publishing** (GitHub OIDC) — there is no long-lived API token stored in the
repo.

Getting there is a one-time, three-step bootstrap.

## 1. First publish (claims the crate name)

Trusted Publishing can only be configured for a crate that already exists, so
the very first publish is done manually by an owner with a crates.io token.

```sh
# Authenticate once with a token from https://crates.io/settings/tokens
# (scope: "publish-new" + "publish-update"). cargo stores it in ~/.cargo.
cargo login

# From a clean checkout of the tag you intend to release (currently v0.3.0):
git checkout v0.3.0
cargo publish -p trove-core --dry-run   # sanity check
cargo publish -p trove-core             # the real upload — irreversible
```

Notes:
- Publishing is **permanent**: a version number can be *yanked* but never
  re-used or deleted. Double-check the version before the real command.
- `trove-core` has no intra-workspace dependencies, so it publishes on its own
  with no ordering concerns.

## 2. Register the trusted publisher (removes the token)

After the crate exists, configure GitHub Actions as a trusted publisher so CI
never needs a stored token:

1. Go to `https://crates.io/crates/trove-core/settings`.
2. Under **Trusted Publishing**, add a GitHub publisher:
   - **Repository owner:** `antimatter-studios`
   - **Repository name:** `trove`
   - **Workflow filename:** `release.yml`
   - **Environment:** `release`

   Both of those must match the workflow exactly. Trusted Publishing keys on
   the filename, so a publisher registered against anything else cannot mint a
   token for this job — and the `publish-crate` job declares
   `environment: release`, which the OIDC claim carries, so leaving the
   environment blank fails too.
3. Save. You can now revoke the manual token from step 1 if you like — CI uses
   short-lived OIDC tokens minted per run.

## 3. Releasing thereafter

Version tags are **only ever cut from `main`** — the publish workflow refuses
any tag whose commit is not contained in `main` (see below). For each release:

1. Land the version bump on `main` (`version` in the root `Cargo.toml`,
   `[workspace.package]`) through the normal PR flow.
2. Tag the merged commit on `main` and push it:
   `git checkout main && git pull && git tag vX.Y.Z && git push origin vX.Y.Z`.

The tag fires one workflow, `release.yml`. Every job runs on Linux through the
runner gate (`<job>-gate` on `antimatter-vps-gate` -> `runner-gate pick
linux-x64`); there are no GitHub macOS or Windows runners. `test` gates the
release build; `build` cross-builds CLI/daemon binaries for darwin-arm64,
darwin-x86_64, linux-x86_64 and linux-arm64 on Linux (`buildbox-apple` with
the Darwin SDK, Zig/cargo-zigbuild and rcodesign for signing/notarization);
`build-desktop` builds the Linux desktop bundles; `build-desktop-macos` builds
the universal macOS `Trove.app` in `buildbox-apple`, signs/notarizes it with
`apple-sign`/`apple-notarize`, and uploads `Trove_<version>_universal.app.zip`
(no `.dmg`: Apple's hdiutil/DMG tooling is not available on Linux); `release`
attaches the artifacts to a GitHub Release; and `publish-crate` publishes
`trove-core vX.Y.Z` to crates.io via OIDC. The final jobs depend on successful
builds, so a failed build never reaches publication. The native Windows `.zip`
is no longer produced because MSVC/NTFS named-pipe runtime tests and NSIS need
a Windows toolchain; CI still compile-checks `x86_64-pc-windows-gnu` on Linux.

The two were separate workflows until #23 folded them together, because one
version and one tag produce one release; splitting them meant two places to
keep a version check in step.

If a publish needs retrying on its own, run `release.yml` from the Actions tab
with `tag` set and `crate_only` ticked — that republishes the crate without
rebuilding the binaries or touching the existing GitHub Release.

The publish job:
- **refuses tags that are not on `main`** — if the tagged commit is not
  contained in `main`, the job fails without publishing, so only reviewed,
  merged code can reach crates.io,
- **verifies** the tag version matches the crate version (fails loudly on a
  mismatch),
- is **idempotent** — if that version is already on crates.io (e.g. a re-run or
  a re-pushed tag) it skips the upload instead of failing.

## Notes

- **Cargo.lock yanked-dep warning.** `cargo publish` may warn that a transitive
  dep (e.g. a yanked `aes` patch) is pinned in `Cargo.lock`. This is harmless
  for a library publish — consumers resolve their own versions — but you can
  clear it with `cargo update` when convenient.
- **Publishing the binaries later.** If you ever want `cargo install trove-cli`
  to work, the binaries' path dependency on `trove-core` must also carry a
  `version` (`trove-core = { path = "...", version = "0.3" }`), and they'd be
  added to the `publish-crate` job. Not done today.
