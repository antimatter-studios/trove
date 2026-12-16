#!/usr/bin/env python3
"""Check, sign and upload Trove's iPhone build to TestFlight, with no Mac.

    testflight.py <Trove.app>                 release: checks, sign, upload
                                              (only in release.yml's job for a pushed vX.Y.Z tag)
    testflight.py <Trove.app> --dry-run       checks and sign; upload nothing
    testflight.py <Trove.app> --build-only    sign only, no release checks (pull requests)
    testflight.py --check-version <x.y.z>     may this version be released?
    testflight.py --next-build-number         App Store Connect's highest build number, plus one

A release is a tag. The commit being uploaded must carry exactly one tag v<int>.<int>.<int>, and that tag
is the app's version (CFBundleShortVersionString): release.yml builds with it. A release or a dry run
stops before signing when:
  - HEAD has no v-tag, or more than one;
  - the tag is malformed;
  - its version is not greater than every other v-tag's;
  - the app's CFBundleShortVersionString is not the tag's version;
  - App Store Connect already has that version (a pre-release version, or builds under it).
So no version reaches TestFlight twice, and nobody re-ships one by hand.

The build number (CFBundleVersion) is App Store Connect's highest build for the app plus one, so it rises
with every upload, whatever the platform.

Signing goes through sign.sh: the "Trove iOS App Store" provisioning profile is fetched from the App
Store Connect API and passed to it with the Apple Distribution identity.

Credentials come from the environment and are never printed:
  APPLE_DIST_P12_FILE, APPLE_DIST_P12_PASSWORD_FILE   Apple Distribution certificate and key
      (a 3DES/SHA1 p12: rcodesign cannot open an AES one)
  ASC_KEY_ID, ASC_ISSUER_ID, ASC_KEY_FILE              App Store Connect API key (.p8)
Needs rcodesign, openssl and zip on PATH, and the Python packages jwt (PyJWT) and cryptography.
"""
import base64
import hashlib
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
APP_DIR = os.path.dirname(os.path.dirname(HERE))
REPO = os.path.dirname(APP_DIR)
PROFILE_NAME = "Trove iOS App Store"
API = "https://api.appstoreconnect.apple.com/"
TAG_PREFIX = "v"
TAG_FORMAT = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")


def die(message):
    print(f"testflight: {message}", file=sys.stderr)
    sys.exit(1)


def say(message):
    print(f"testflight: {message}", file=sys.stderr)


def env(name):
    value = os.environ.get(name, "")
    if not value:
        die(f"{name} is not set")
    return value


def bundle_id():
    with open(os.path.join(APP_DIR, "src-tauri", "tauri.conf.json")) as f:
        return json.load(f)["identifier"]


def token():
    import jwt
    now = int(time.time())
    with open(env("ASC_KEY_FILE")) as f:
        key = f.read()
    return jwt.encode({"iss": env("ASC_ISSUER_ID"), "iat": now, "exp": now + 1200, "aud": "appstoreconnect-v1"},
                      key, algorithm="ES256", headers={"kid": env("ASC_KEY_ID"), "typ": "JWT"})


def call(method, path, body=None):
    """One App Store Connect request. A server error (it answers HTTP 500 UNEXPECTED_ERROR now and
    then) is retried before it is returned."""
    for attempt in range(4):
        request = urllib.request.Request(
            path if path.startswith("http") else API + path, method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Authorization": "Bearer " + token(), "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request) as response:
                raw = response.read()
                return response.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as error:
            raw = error.read()
            result = error.code, json.loads(raw) if raw else {}
            if error.code < 500 or attempt == 3:
                return result
            time.sleep(10 * (attempt + 1))
    raise AssertionError("unreachable")


def ok(result, what):
    status, body = result
    if status >= 300:
        die(f"{what}: HTTP {status}: {json.dumps(body.get('errors', body))[:800]}")
    return body


def app_id():
    found = ok(call("GET", f"v1/apps?filter[bundleId]={bundle_id()}"), "app")["data"]
    if not found:
        die(f"App Store Connect has no app for {bundle_id()}")
    return found[0]["id"]


def tags(*args):
    done = subprocess.run(["git", "-C", REPO, "tag", "--list", TAG_PREFIX + "*", *args],
                          capture_output=True, text=True)
    if done.returncode:
        die(f"git could not list the tags: {done.stderr.strip()}")
    return done.stdout.split()


def parse(tag):
    match = TAG_FORMAT.fullmatch(tag)
    return tuple(int(part) for part in match.groups()) if match else None


def tagged_version():
    """The version HEAD is released as: its one v-tag. Fails loudly without exactly one."""
    here = tags("--points-at", "HEAD")
    if not here:
        die("HEAD has no v<major>.<minor>.<patch> tag. A release is a tag on a main commit; "
            "its version is never set by hand")
    if len(here) > 1:
        die(f"HEAD has more than one release tag ({', '.join(here)}): one commit is one release")
    if not parse(here[0]):
        die(f"the tag {here[0]} is malformed: it must be v<int>.<int>.<int>")
    return here[0][len(TAG_PREFIX):]


def check_new_version(version, own_tag=None):
    """Fails loudly unless `version` is well formed, greater than every other v-tag, and unknown to App
    Store Connect. `own_tag` is the tag being released, which is not compared with itself."""
    wanted = parse(TAG_PREFIX + version)
    if not wanted:
        die(f"the version {version!r} is malformed: it must be <int>.<int>.<int>")
    others = [(parse(t), t) for t in tags() if t != own_tag and parse(t)]
    if others:
        newest, newest_tag = max(others)
        if wanted <= newest:
            die(f"version {version} is already used: {newest_tag} exists, and a release must be greater "
                "than every v-tag. Tag a newer version")
    application = app_id()
    quoted = urllib.parse.quote(version)
    pre = ok(call("GET", f"v1/preReleaseVersions?filter[app]={application}&filter[version]={quoted}"
                         "&filter[platform]=IOS&limit=1"), "pre-release versions")
    builds = ok(call("GET", f"v1/builds?filter[app]={application}"
                            f"&filter[preReleaseVersion.version]={quoted}&limit=1"), "builds")
    if pre["data"] or builds["data"]:
        die(f"version {version} is already used: App Store Connect already has it. Tag a newer version")
    say(f"version {version} is new (no v-tag at or above it, none in App Store Connect)")


def next_build_number():
    """One more than the highest build number App Store Connect has for the app (1 for the first)."""
    body = ok(call("GET", f"v1/builds?filter[app]={app_id()}&sort=-uploadedDate&limit=200"
                          "&fields[builds]=version"), "builds")
    numbers = [int(b["attributes"]["version"]) for b in body["data"]
               if str(b["attributes"]["version"]).isdigit()]
    return max(numbers, default=0) + 1


def pipeline_guard(app_version):
    """An upload runs only in release.yml's job for a pushed v-tag, never by hand."""
    ref = os.environ.get("GITHUB_REF", "")
    if os.environ.get("GITHUB_ACTIONS") != "true":
        die("an upload runs only in the release pipeline, for a pushed vX.Y.Z tag. "
            "Use --dry-run or --build-only here")
    if not ref.startswith("refs/tags/" + TAG_PREFIX) or os.environ.get("GITHUB_REF_TYPE") != "tag":
        die(f"an upload runs only for a pushed vX.Y.Z tag, and this job is for {ref or 'no ref'}")
    if ref[len("refs/tags/" + TAG_PREFIX):] != app_version:
        die(f"this job is for {ref}, but the app says version {app_version}")


def fetch_profile():
    body = ok(call("GET", f"v1/profiles?filter[name]={urllib.parse.quote(PROFILE_NAME)}"
                          "&fields[profiles]=name,profileState,profileContent"), "profile")
    active = [p for p in body["data"] if p["attributes"]["profileState"] == "ACTIVE"]
    if not active:
        die(f'no active provisioning profile named "{PROFILE_NAME}"')
    return active[0]["attributes"]["profileContent"]  # base64 of the CMS-signed profile


def sign(app, ipa):
    """sign.sh embeds the profile, signs with the profile's entitlements and packages the .ipa."""
    with open(env("APPLE_DIST_P12_FILE"), "rb") as f:
        p12 = base64.b64encode(f.read()).decode()
    with open(env("APPLE_DIST_P12_PASSWORD_FILE")) as f:
        password = f.read().rstrip("\n")
    child = dict(os.environ, IOS_DIST_P12_BASE64=p12, IOS_DIST_P12_PASSWORD=password,
                 IOS_PROFILE_BASE64=fetch_profile(), APP=app, OUT=ipa)
    subprocess.run([os.path.join(HERE, "sign.sh")], env=child, check=True)


def upload(ipa, version, build):
    application = app_id()
    upload_id = ok(call("POST", "v1/buildUploads", {"data": {
        "type": "buildUploads",
        "attributes": {"cfBundleShortVersionString": version, "cfBundleVersion": build, "platform": "IOS"},
        "relationships": {"app": {"data": {"type": "apps", "id": application}}}}}), "build upload")["data"]["id"]
    size = os.path.getsize(ipa)
    file = ok(call("POST", "v1/buildUploadFiles", {"data": {
        "type": "buildUploadFiles",
        "attributes": {"assetType": "ASSET", "fileName": os.path.basename(ipa), "fileSize": size,
                       "uti": "com.apple.ipa"},
        "relationships": {"buildUpload": {"data": {"type": "buildUploads", "id": upload_id}}}}}), "upload file")
    file_id = file["data"]["id"]
    with open(ipa, "rb") as f:
        for operation in file["data"]["attributes"]["uploadOperations"]:
            f.seek(operation["offset"])
            chunk = f.read(operation["length"])
            request = urllib.request.Request(operation["url"], data=chunk, method=operation["method"])
            for header in operation.get("requestHeaders") or []:
                request.add_header(header["name"], header["value"])
            with urllib.request.urlopen(request) as response:
                if response.status >= 300:
                    die(f"upload part at {operation['offset']}: HTTP {response.status}")
    with open(ipa, "rb") as f:
        md5 = hashlib.md5(f.read()).hexdigest()
    ok(call("PATCH", f"v1/buildUploadFiles/{file_id}", {"data": {
        "type": "buildUploadFiles", "id": file_id,
        "attributes": {"uploaded": True,
                       "sourceFileChecksums": {"file": {"hash": md5, "algorithm": "MD5"}}}}}), "finish upload")
    say(f"uploaded {os.path.basename(ipa)} ({size} bytes) as {version} ({build})")
    for _ in range(90):
        state = ok(call("GET", f"v1/buildUploads/{upload_id}"), "upload state")["data"]["attributes"]
        current = state.get("state", {})
        label = current.get("state") if isinstance(current, dict) else current
        if label == "FAILED":
            die(f"App Store Connect rejected the build: {json.dumps(current)[:1500]}")
        if label == "COMPLETE":
            say(f"App Store Connect accepted {version} ({build})")
            return
        time.sleep(20)
    die(f"App Store Connect had not finished processing {version} ({build}) after 30 minutes")


def main():
    flags = {a for a in sys.argv[1:] if a.startswith("--")}
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    known = {"--build-only", "--dry-run", "--check-version", "--next-build-number"}
    if flags - known or len(flags) > 1:
        die(__doc__.strip().splitlines()[2].strip())
    if "--next-build-number" in flags:
        print(next_build_number())
        return
    if "--check-version" in flags:
        if len(args) != 1:
            die("usage: testflight.py --check-version <x.y.z>")
        check_new_version(args[0])
        return
    if len(args) != 1 or not args[0].endswith(".app"):
        die("usage: testflight.py <Trove.app> [--dry-run | --build-only]")
    app = os.path.abspath(args[0])
    with open(os.path.join(app, "Info.plist"), "rb") as f:
        info = plistlib.load(f)
    version, build = info["CFBundleShortVersionString"], info["CFBundleVersion"]
    if info.get("CFBundleIdentifier") != bundle_id():
        die(f"the app is {info.get('CFBundleIdentifier')}, not {bundle_id()}")
    if not flags:
        pipeline_guard(version)
    if "--build-only" not in flags:
        own = tagged_version()
        if version != own:
            die(f"the app says version {version}, but HEAD's tag says {own}: build it from the tagged commit")
        check_new_version(version, own_tag=TAG_PREFIX + version)
    with tempfile.TemporaryDirectory() as work:
        os.chmod(work, 0o700)
        ipa = os.path.join(work, "Trove.ipa")
        sign(app, ipa)
        out = os.path.join(os.path.dirname(app), "Trove.ipa")
        shutil.copy(ipa, out)
        say(f"signed {out} as {version} ({build})")
        if "--dry-run" in flags or "--build-only" in flags:
            say("nothing uploaded")
            return
        upload(out, version, build)


if __name__ == "__main__":
    main()
