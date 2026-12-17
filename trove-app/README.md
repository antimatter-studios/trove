# trove-app

A desktop database manager — the GUI front-end for [`trove-core`](https://github.com/antimatter-studios/trove).

Built with Tauri 2 (Rust backend) and React + Vite (frontend). The Rust side links
`trove-core` directly and exposes a small command surface; the unlocked database lives
in backend memory and the UI only ever sees non-secret entry summaries until it asks
for a specific field.

## Status

Early scaffold. Working vertical slice: open a `.kdbx` database with a master password
and browse its entries. Creating entries, editing fields, and copy-to-clipboard are
not built yet.

## Install

macOS (via Homebrew) — installs the app **and** the `trove`/`troved` runtime it
depends on:

```sh
brew install --cask antimatter-studios/tap/trove-desktop
```

Linux and Windows: download the `.deb` / `.AppImage` (Linux) or `.exe` (Windows)
from [Releases](https://github.com/antimatter-studios/trove/releases).
Homebrew casks are macOS-only, so there is no `brew` path on those platforms.

## Develop

```sh
npm install
npm run tauri dev      # run the desktop app
npm test               # frontend unit tests (Vitest)
npm run test:rust      # backend tests (cargo)
```

`trove-core` is linked directly from the workspace
(`trove-core = { path = "../../crates/trove-core" }`), so a change to the core
crate is picked up immediately — no crates.io publish or version bump needed while
co-developing. The crate is still published to crates.io for external consumers.

## Signing

After `buildbox run ios`, run `trove-app/scripts/ios/sign.sh` in the
`buildbox-apple-swift` image or on a machine with `rcodesign`, OpenSSL,
Python 3, and `zip`. Supply the signing inputs through these environment variables.

- `IOS_DIST_P12_BASE64` holds the base64-encoded Apple Distribution identity
  from the Trove entry `Apple/MacAppStore/app_distribution`. Re-export the
  `.p12` with 3DES using the OpenSSL command in [sign.sh](scripts/ios/sign.sh).
- `IOS_DIST_P12_PASSWORD` holds the password set when re-exporting the `.p12`.
- `IOS_PROFILE_BASE64` holds the base64-encoded `.mobileprovision` for the
  **Trove iOS App Store** provisioning profile.

The script packages a signed copy of `trove-app/build/ios/device/Trove.app`
as `trove-app/build/ios/device/Trove.ipa`. Set `APP` to use another input
bundle or `OUT` to choose another IPA path.

## Releasing to TestFlight

A release is a `vX.Y.Z` tag on a `main` commit, the same tag that releases the
CLI and the desktop app. Pushing it runs the **iOS to TestFlight** job in
[release.yml](../.github/workflows/release.yml), on a Linux runner in the
`buildbox-apple-swift` image:

1. The version comes from the tag only: `APP_VERSION` stamps
   `CFBundleShortVersionString`.
2. The build number (`CFBundleVersion`) is App Store Connect's highest build
   for the app plus one, so it rises with every upload. The same `BUILD_NUMBER`
   reaches Rust's `build.rs` and the app's title bar, which shows the release
   build as `0.28.1 (2)`; desktop/dev builds without it omit the parenthetical.
3. `buildbox run ios` builds the app; [testflight.py](scripts/ios/testflight.py)
   fetches the **Trove iOS App Store** profile, signs through `sign.sh` and
   uploads through App Store Connect's build upload API.

`testflight.py` refuses to upload when HEAD has no `vX.Y.Z` tag or more than
one, when the tag is malformed or not above every earlier tag, when the app's
version differs from the tag, when App Store Connect already has that version,
and anywhere but the release job for a pushed tag. So a version reaches
TestFlight once. Check a version before tagging with
`testflight.py --check-version X.Y.Z`.

Every pull request that touches the app also signs it with the real identity
(`--build-only`), so a broken signing setup shows before a release.

The job reads the repository secrets `APPLE_SDK_TOKEN`, `APPLE_DIST_P12`
(base64 of a 3DES/SHA1 `.p12`), `APPLE_DIST_P12_PASSWORD`, `ASC_KEY_ID`,
`ASC_ISSUER_ID` and `ASC_KEY_P8`. They were made from the Trove entries
`Apple/MacAppStore/app_distribution` and `Apple/AppStoreConnectAPI`.

After TestFlight accepts the build, the **Apply App Store Connect config** job
downloads and verifies (SHA256 + build provenance attestation) the pinned `asc`
release, waits for that build to become `VALID`, and runs `asc apply` with the
committed [`app-store-connect.yaml`](../app-store-connect.yaml). That attaches
the new build to iOS App Store version `1.0` and enforces the `Me` internal beta
group/tester state using the flat `ASC_KEY_ID` / `ASC_ISSUER_ID` /
`ASC_KEY_P8` secrets in a private temp file; it never prints secrets, deletes
data, or submits for review. Locally, review and apply the same file with
`asc plan --app trove --trove-vault "$TROVE_VAULT"` and (explicitly)
`asc apply --app trove --trove-vault "$TROVE_VAULT"`, using Trove CLI value
sources from the `Apple/AppStoreConnectAPI` entry.

## Favorites

The star and Favorites view use the ordinary KDBX entry tag `Favorite` (matched
without regard to case). Other KeePass clients see it as a normal tag; the
desktop presents it through the star rather than a separate tag label. Legacy
`_TroveFav` fields are ignored; toggle the star to set the native tag. Other
entry tags are preserved.

## Database menu

Each database in the dropdown has two icon buttons:

- **Save** (disk icon) explicitly writes the unlocked database to disk. Entry
  edits still save automatically. Save is disabled for locked or read-only
  databases, and failures remain visible in the dropdown.
- **Remove** (close icon) closes the database and forgets its registration so
  it does not return on restart. Its `.kdbx` file is never deleted or rewritten.
  The database's session effects are cleaned up as with an explicit database
  lock. Use **Open database** to register the same file again later.

Removing the active database selects another unlocked database when available;
removing the last database shows the open dialog.

## License

MIT — see [LICENSE](LICENSE).
