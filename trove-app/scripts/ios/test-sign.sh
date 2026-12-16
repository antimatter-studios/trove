#!/usr/bin/env bash
# Exercise the signing pipeline with a disposable identity and a real iOS Mach-O.
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
umask 077
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

export APP="$tmp/Unsigned Trove.app" OUT="$tmp/Signed Trove.ipa"
mkdir "$APP"
python3 - "$APP/Info.plist" "$tmp/profile.plist" "$tmp/mismatch.plist" <<'PY'
import plistlib
import sys
from pathlib import Path

info_path, profile_path, mismatch_path = map(Path, sys.argv[1:])
info_path.write_bytes(plistlib.dumps({
    "CFBundleExecutable": "Trove",
    "CFBundleIdentifier": "com.example.trove",
    "CFBundlePackageType": "APPL",
}, fmt=plistlib.FMT_BINARY))
profile = {
    "TeamIdentifier": ["TESTTEAM01"],
    "Entitlements": {
        "application-identifier": "TESTTEAM01.com.example.*",
        "com.apple.developer.team-identifier": "TESTTEAM01",
        "get-task-allow": True,
        "keychain-access-groups": ["TESTTEAM01.*", "TESTTEAM01.shared"],
    },
}
profile_path.write_bytes(plistlib.dumps(profile))
profile["Entitlements"]["application-identifier"] = "TESTTEAM01.com.other.*"
mismatch_path.write_bytes(plistlib.dumps(profile))
PY

# An unsigned arm64 iOS executable, encoded with gzip -n -9 and base64.
# Committed prebuilt so this test needs neither the Apple SDK nor an iOS linker.
#   printf 'int main(void) { return 0; }\n' |
#     clang -target arm64-apple-ios15.0 -fuse-ld=lld -nostdlib -Wl,-e,_main \
#       -Wl,-no_adhoc_codesign -x c - -o Trove
base64 --decode <<'MACHO' | gzip -d > "$APP/Trove"
H4sIAAAAAAACA+3dz2sTQRTA8bebFgsWs2AP/ughvfgDhETrod4iTajFWEtJQbyM1awk0EaoCdbb
Xgpe/RO85eytt/4H4sVL/wEv/QcqtH1vd2jWNLR4le8HHjNvM/tmZ7LXYX8cHR5PiwSiQo1rGgPt
7ErJLslNjWcazq0+Xaq/rq+9lHMCuZzV+Z3WadZfNcfcn4zc4PNJH6G/7Fwv3ukNh52rV83qzeTy
MF934u+ZnOt3P3W6Ldfpvv8wpt6Mr7cQDfPwknVm+9VYXnlery03h+uxOoOR9Q1ye5Dfx8c6IvLj
KtrM+7zic3uGGxrtJOt/0db+sasaqyPPFMrFz3yRB34e28c0PHtPbD59d6Tc/7hd3uy8Lbc+b7b8
77f9fY1G7XB9/WHt25Nb3w/+vDh+5O/LnqeYRpD+LSJXgutyT9d5Nl/OHQ1b/xtd55S2933eTgQA
AAAAAAAAAAAAAAAAAAAAAAAAAAAA/gsni/JTJFk7Kcqe9r/uF9wvO489K9l59JIfZ216ZjvSpiqy
IFnYeXjx/YLYefBAIrYVAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIB/VpLsm/IVn+e/Q18YHRw4mZRw
a6PTlTm31XbxTvyu34tdO95oxdtyd0KSJBh+bt4SYxeK1q1m9afSPDqbryQurenG1DSniPE0u6iA
AAA=
MACHO
chmod +x "$APP/Trove"
printf 'fixture resource\n' > "$APP/resource.txt"
ln -s resource.txt "$APP/resource-link"

export IOS_DIST_P12_PASSWORD=test-password
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -sha256 -subj '/CN=Trove Test Signing' \
  -addext 'keyUsage=digitalSignature' -addext 'extendedKeyUsage=codeSigning' \
  -keyout "$tmp/test.key" -out "$tmp/test.crt" > "$tmp/openssl.log" 2>&1 ||
  { cat "$tmp/openssl.log" >&2; exit 1; }
openssl pkcs12 -export -legacy -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1 \
  -inkey "$tmp/test.key" -in "$tmp/test.crt" -out "$tmp/test.p12" -passout env:IOS_DIST_P12_PASSWORD
IOS_DIST_P12_BASE64=$(base64 < "$tmp/test.p12")
export IOS_DIST_P12_BASE64

for fixture in profile mismatch; do
  openssl smime -sign -binary -nodetach -outform DER -in "$tmp/$fixture.plist" \
    -signer "$tmp/test.crt" -inkey "$tmp/test.key" -out "$tmp/$fixture.mobileprovision"
done

if IOS_PROFILE_BASE64=$(base64 < "$tmp/mismatch.mobileprovision") \
  "$script_dir/sign.sh" > "$tmp/mismatch.log" 2>&1; then
  echo "Signing unexpectedly accepted a mismatched provisioning profile" >&2
  exit 1
fi
grep -F 'does not match bundle ID' "$tmp/mismatch.log"
test ! -e "$OUT"

IOS_PROFILE_BASE64=$(base64 < "$tmp/profile.mobileprovision") "$script_dir/sign.sh"
test -s "$OUT"
unzip -q "$OUT" -d "$tmp/unpacked"
bundle=$tmp/unpacked/Payload/Trove.app
cmp "$tmp/profile.mobileprovision" "$bundle/embedded.mobileprovision"
test -s "$bundle/_CodeSignature/CodeResources"
test "$(readlink "$bundle/resource-link")" = resource.txt
rcodesign verify "$bundle/Trove"
rcodesign extract signature-raw "$bundle/Trove" > "$tmp/signature"
python3 - "$tmp/signature" "$tmp/profile.plist" <<'PY'
import plistlib
import re
import sys
from pathlib import Path

signature_path, profile_path = map(Path, sys.argv[1:])
xml = re.search(rb"<plist\b.*?</plist>", signature_path.read_bytes(), re.S)
assert xml, "Signature is missing its XML entitlements"
expected = plistlib.loads(profile_path.read_bytes())["Entitlements"]
expected["application-identifier"] = "TESTTEAM01.com.example.trove"
expected["get-task-allow"] = False
assert plistlib.loads(xml[0]) == expected, "Signed entitlements differ from the profile grants"
PY
echo "Signing test passed"
