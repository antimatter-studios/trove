#!/usr/bin/env bash
# Notarize signed macOS release artifacts with Apple's notary service.
#
# A .dmg is submitted on its own and the ticket is stapled to it. Bare Mach-O
# binaries (the CLI tarball) cannot hold a stapled ticket, so they are zipped
# together and submitted once; Gatekeeper then fetches the ticket online the
# first time a binary runs.
#
# Fails unless every submission comes back Accepted, and prints the notary log
# when one does not.
#
# Usage:
#   APPLE_ID=… APPLE_PASSWORD=… APPLE_TEAM_ID=… scripts/notarize-macos.sh <path> [path...]
#
# APPLE_PASSWORD is an app-specific password for APPLE_ID, not the account
# password.
set -euo pipefail

if [[ $# -eq 0 ]]; then
  echo "usage: $0 <file.dmg | App.app | binary> [more...]" >&2
  exit 2
fi

if [[ "$(uname -s)" != "Darwin" ]]; then
  # Linux (buildbox-apple / pipeline): notarize with rcodesign and an App Store
  # Connect API key. Bare binaries are zipped together (they cannot be stapled);
  # .app/.dmg bundles are submitted and stapled directly.
  command -v rcodesign >/dev/null || {
    echo "notarize-macos: rcodesign is not on PATH (use the buildbox-apple image)" >&2
    exit 1
  }
  : "${APPLE_ASC_KEY_ID:?notarize-macos: APPLE_ASC_KEY_ID is not set}"
  : "${APPLE_ASC_ISSUER_ID:?notarize-macos: APPLE_ASC_ISSUER_ID is not set}"
  : "${APPLE_ASC_KEY_FILE:?notarize-macos: APPLE_ASC_KEY_FILE is not set}"
  [[ -f "$APPLE_ASC_KEY_FILE" ]] || { echo "notarize-macos: no key file at $APPLE_ASC_KEY_FILE" >&2; exit 1; }
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  chmod 700 "$work"
  rcodesign encode-app-store-connect-api-key --output-path "$work/key.json" \
    "$APPLE_ASC_ISSUER_ID" "$APPLE_ASC_KEY_ID" "$APPLE_ASC_KEY_FILE" >/dev/null
  submit() {
    rcodesign notary-submit --api-key-file "$work/key.json" --wait --max-wait-seconds 1800 "$@"
  }
  binaries=()
  for target in "$@"; do
    if [[ ! -e "$target" ]]; then
      echo "notarize-macos: no such path: $target" >&2
      exit 1
    fi
    case "$target" in
      *.dmg|*.app) submit --staple "$target" ;;
      *) binaries+=("$target") ;;
    esac
  done
  if [[ ${#binaries[@]} -gt 0 ]]; then
    mkdir -p "$work/bin"
    cp "${binaries[@]}" "$work/bin/"
    (cd "$work" && zip -qry binaries.zip bin)
    submit "$work/binaries.zip"
  fi
  exit 0
fi

: "${APPLE_ID:?notarize-macos: APPLE_ID is not set}"
: "${APPLE_PASSWORD:?notarize-macos: APPLE_PASSWORD is not set}"
: "${APPLE_TEAM_ID:?notarize-macos: APPLE_TEAM_ID is not set}"

creds=(--apple-id "$APPLE_ID" --password "$APPLE_PASSWORD" --team-id "$APPLE_TEAM_ID")
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

submit() {
  local file="$1" out id status
  out="$work/submit.json"
  echo "notarize-macos: submitting $(basename "$file")"
  # notarytool exits non-zero on Invalid too, so read the status either way.
  xcrun notarytool submit "$file" "${creds[@]}" --wait --output-format json \
    > "$out" || true
  id="$(plutil -extract id raw -o - "$out" 2>/dev/null || true)"
  status="$(plutil -extract status raw -o - "$out" 2>/dev/null || true)"
  echo "notarize-macos: $(basename "$file") -> ${status:-no status} (id ${id:-none})"
  if [[ "$status" != "Accepted" ]]; then
    cat "$out" >&2
    if [[ -n "$id" ]]; then
      xcrun notarytool log "$id" "${creds[@]}" >&2 || true
    fi
    exit 1
  fi
}

binaries=()
for target in "$@"; do
  if [[ ! -e "$target" ]]; then
    echo "notarize-macos: no such path: $target" >&2
    exit 1
  fi
  case "$target" in
    *.dmg)
      submit "$target"
      xcrun stapler staple "$target"
      xcrun stapler validate "$target"
      ;;
    *)
      binaries+=("$target")
      ;;
  esac
done

if [[ ${#binaries[@]} -gt 0 ]]; then
  mkdir "$work/bin"
  cp "${binaries[@]}" "$work/bin/"
  ditto -c -k "$work/bin" "$work/binaries.zip"
  submit "$work/binaries.zip"
fi
