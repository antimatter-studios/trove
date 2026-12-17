#!/usr/bin/env bash
# Code-sign macOS binaries with a Developer ID certificate and the hardened
# runtime.
#
# WHY THIS MATTERS BEYOND GATEKEEPER. troved holds decrypted database material in
# process memory, and (with the system-agent integration on) hands SSH keys to
# the OS agent. An *unsigned* troved can be attached to by any process running
# as the same user — `task_for_pid` succeeds, so its memory is readable.
# Apple's own /usr/bin/ssh-agent is SIP-protected and refuses that. Signing with
# the hardened runtime, and without the get-task-allow entitlement, puts troved
# in the same class: debuggers are refused.
#
# This script signs CLI/daemon binaries; scripts/notarize-macos.sh notarizes
# them. Release signing is conditional on APPLE_CERTIFICATE being configured.
#
# Usage:
#   scripts/sign-macos.sh <path> [path...]
#   IDENTITY="Developer ID Application: Someone (TEAMID)" scripts/sign-macos.sh …
#
# With no IDENTITY, the sole Developer ID Application identity in the keychain
# is used; ambiguity is an error rather than a guess.
set -euo pipefail

if [[ $# -eq 0 ]]; then
  echo "usage: $0 <binary-or-app> [more...]" >&2
  exit 2
fi

if [[ "$(uname -s)" != "Darwin" ]]; then
  # Linux (buildbox-apple / pipeline): sign with rcodesign instead of codesign.
  command -v rcodesign >/dev/null || {
    echo "sign-macos: rcodesign is not on PATH (use the buildbox-apple image)" >&2
    exit 1
  }
  args=(--code-signature-flags runtime)
  if [[ -n "${APPLE_P12_FILE:-}" ]]; then
    [[ -f "$APPLE_P12_FILE" && -f "${APPLE_P12_PASSWORD_FILE:-}" ]] || {
      echo "sign-macos: APPLE_P12_FILE needs APPLE_P12_PASSWORD_FILE beside it" >&2
      exit 1
    }
    args+=(--for-notarization --p12-file "$APPLE_P12_FILE" --p12-password-file "$APPLE_P12_PASSWORD_FILE")
  fi
  for target in "$@"; do
    if [[ ! -e "$target" ]]; then
      echo "sign-macos: no such path: $target" >&2
      exit 1
    fi
    rcodesign sign "${args[@]}" "$target"
    rcodesign verify "$target"
    echo "sign-macos: signed $target with rcodesign"
  done
  exit 0
fi

resolve_identity() {
  if [[ -n "${IDENTITY:-}" ]]; then
    printf '%s' "$IDENTITY"
    return
  fi
  local found
  found=$(security find-identity -v -p codesigning \
          | grep "Developer ID Application" \
          | sed -E 's/.*"(.*)"/\1/')
  local count
  count=$(printf '%s\n' "$found" | grep -c . || true)
  if [[ "$count" -eq 0 ]]; then
    echo "sign-macos: no 'Developer ID Application' identity in the keychain." >&2
    echo "            Install one, or set IDENTITY= to choose explicitly." >&2
    exit 1
  fi
  if [[ "$count" -gt 1 ]]; then
    echo "sign-macos: several Developer ID identities found; set IDENTITY= to pick one:" >&2
    printf '  %s\n' "$found" >&2
    exit 1
  fi
  printf '%s' "$found"
}

ID="$(resolve_identity)"
echo "sign-macos: signing as ${ID}"

for target in "$@"; do
  if [[ ! -e "$target" ]]; then
    echo "sign-macos: no such path: $target" >&2
    exit 1
  fi
  # --options runtime is the hardened runtime; --timestamp is required for
  # notarization later and is harmless now. Bundles are signed deep so the
  # embedded helpers are covered.
  extra=()
  [[ -d "$target" ]] && extra+=(--deep)
  codesign --force --timestamp --options runtime \
           ${extra[@]+"${extra[@]}"} \
           --sign "$ID" "$target"
  codesign --verify --strict --verbose=2 "$target" 2>&1 | sed 's/^/  /'
  # Prove the property we actually care about: no get-task-allow, so a
  # same-uid debugger can't attach.
  if codesign -d --entitlements - "$target" 2>/dev/null | grep -q "get-task-allow"; then
    echo "sign-macos: $target carries get-task-allow; its memory is still readable" >&2
    exit 1
  fi
  echo "sign-macos: signed $target"
done
