#!/usr/bin/env bash
# Sign the device build and package it for App Store Connect.
#
# rcodesign 0.29 cannot read AES-encrypted PKCS#12 files. Re-export the
# certificate and key as 3DES with OpenSSL 3:
#   openssl pkcs12 -export -legacy -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1 \
#     -inkey key.pem -in cert.pem -out distribution.p12
set +x
set -euo pipefail

if (( $# )); then
  echo "Configure signing through environment variables. See trove-app/README.md." >&2
  exit 2
fi

: "${IOS_DIST_P12_BASE64:?Set IOS_DIST_P12_BASE64 to the base64-encoded distribution identity}"
: "${IOS_DIST_P12_PASSWORD?Set IOS_DIST_P12_PASSWORD to the distribution identity password}"
: "${IOS_PROFILE_BASE64:?Set IOS_PROFILE_BASE64 to the base64-encoded provisioning profile}"

app_dir=$(cd "$(dirname "$0")/../.." && pwd)
app=${APP:-$app_dir/build/ios/device/Trove.app}
app=${app%/}
out=${OUT:-${app%.app}.ipa}
if [[ ! -f $app/Info.plist ]]; then
  echo "App bundle has no Info.plist at $app/Info.plist" >&2
  exit 1
fi

umask 077
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
tmp=$(cd -- "$tmp" && pwd)

printf '%s' "$IOS_DIST_P12_BASE64" | base64 --decode > "$tmp/distribution.p12"
printf '%s' "$IOS_DIST_P12_PASSWORD" > "$tmp/password"
printf '%s' "$IOS_PROFILE_BASE64" | base64 --decode > "$tmp/profile.mobileprovision"
unset IOS_DIST_P12_BASE64 IOS_DIST_P12_PASSWORD IOS_PROFILE_BASE64

# Check the CMS signature while extracting the plist, without requiring the
# host to trust the profile's certificate chain.
openssl smime -binary -inform DER -verify -noverify \
  -in "$tmp/profile.mobileprovision" -out "$tmp/profile.plist"

executable=$(python3 - "$app/Info.plist" "$tmp/profile.plist" "$tmp/entitlements.plist" <<'PY'
import plistlib
import sys
from pathlib import Path

info_path, profile_path, entitlements_path = map(Path, sys.argv[1:])
try:
    info = plistlib.loads(info_path.read_bytes())
    bundle_id = info["CFBundleIdentifier"]
    executable = info["CFBundleExecutable"]
    profile = plistlib.loads(profile_path.read_bytes())
    entitlements = profile["Entitlements"]
    teams = profile["TeamIdentifier"]
    app_id = entitlements["application-identifier"]
except (KeyError, OSError, TypeError, ValueError, plistlib.InvalidFileException) as exc:
    sys.exit(f"Could not read the app Info.plist or provisioning profile: {exc}")

if not isinstance(bundle_id, str) or not bundle_id or "*" in bundle_id:
    sys.exit("App Info.plist must specify a concrete CFBundleIdentifier")
if (not isinstance(executable, str) or not executable or
        Path(executable).name != executable or not (info_path.parent / executable).is_file()):
    sys.exit("App Info.plist must specify an existing CFBundleExecutable in the app bundle")
if not isinstance(teams, list) or not teams or not all(isinstance(t, str) and t for t in teams):
    sys.exit("Provisioning profile has no valid TeamIdentifier")
if not isinstance(app_id, str):
    sys.exit("Provisioning profile has no valid application-identifier")

for team in teams:
    expected = f"{team}.{bundle_id}"
    if app_id == expected or (
        app_id.endswith(".*") and app_id.count("*") == 1 and expected.startswith(app_id[:-1])
    ):
        entitlements["application-identifier"] = expected
        break
else:
    sys.exit(f"Provisioning profile app ID {app_id!r} does not match bundle ID {bundle_id!r}")

entitlements["get-task-allow"] = False
entitlements_path.write_bytes(plistlib.dumps(entitlements))
print(executable)
PY
)

# Work on the packaged copy so signing can be retried from the same build.
mkdir "$tmp/Payload"
bundle=$tmp/Payload/Trove.app
cp -a -- "$app" "$bundle"
cp -- "$tmp/profile.mobileprovision" "$bundle/embedded.mobileprovision"
rcodesign sign --p12-file "$tmp/distribution.p12" --p12-password-file "$tmp/password" \
  --entitlements-xml-file "$tmp/entitlements.plist" --timestamp-url none "$bundle"
# rcodesign 0.29 verifies Mach-O executables.
rcodesign verify "$bundle/$executable"

(cd "$tmp" && zip -qry Trove.ipa Payload/Trove.app)
mv -f -- "$tmp/Trove.ipa" "$out"
printf 'Signed IPA written to %s\n' "$out"
