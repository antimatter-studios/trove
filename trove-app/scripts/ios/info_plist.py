#!/usr/bin/env python3
"""Write Trove's iOS Info.plist without Xcode.

Starts from gen/apple/trove-app_iOS/Info.plist (what `tauri ios init`
generated), fills in what Xcode would substitute, and adds what Xcode adds at
build time: the DT* keys that record the SDK, the platform keys, the launch
screen and the icon keys from the asset catalog compiler's partial plist.
App Store Connect rejects an upload whose DT* keys are missing.
"""
import argparse
import json
import os
import plistlib

# The Xcode the SDK packages come from (buildbox sdks/apple, Xcode 27.2).
XCODE_VERSION = os.environ.get("XCODE_VERSION", "2720")
XCODE_BUILD = os.environ.get("XCODE_BUILD", "27B52")

ap = argparse.ArgumentParser()
ap.add_argument("--app-dir", required=True)
ap.add_argument("--sdk", required=True)
ap.add_argument("--platform", required=True, choices=["iphoneos", "iphonesimulator"])
ap.add_argument("--min-ios", required=True)
ap.add_argument("--version", default="")
ap.add_argument("--build-number", default="")
ap.add_argument("--partial", required=True)
ap.add_argument("--output", required=True)
a = ap.parse_args()

src_tauri = os.path.join(a.app_dir, "src-tauri")
conf = json.load(open(os.path.join(src_tauri, "tauri.conf.json")))
with open(os.path.join(src_tauri, "gen/apple/trove-app_iOS/Info.plist"), "rb") as f:
    info = plistlib.load(f)
with open(os.path.join(a.sdk, "SDKSettings.json")) as f:
    sdk_version = json.load(f)["Version"]
with open(os.path.join(a.sdk, "System/Library/CoreServices/SystemVersion.plist"), "rb") as f:
    sdk_build = plistlib.load(f)["ProductBuildVersion"]

name = conf["productName"]
version = a.version or conf["version"]
info.update({
    "CFBundleDevelopmentRegion": "en",
    "CFBundleExecutable": name,
    "CFBundleIdentifier": conf["identifier"],
    "CFBundleName": name,
    "CFBundleDisplayName": name,
    "CFBundleShortVersionString": version,
    "CFBundleVersion": a.build_number or "1",
    "CFBundleSupportedPlatforms": ["iPhoneOS" if a.platform == "iphoneos" else "iPhoneSimulator"],
    "MinimumOSVersion": a.min_ios,
    "UIDeviceFamily": [1, 2],
    # No storyboard compiler off a Mac: an empty UILaunchScreen gives the
    # plain launch screen the storyboard draws.
    "UILaunchScreen": {},
    "DTPlatformName": a.platform,
    "DTPlatformVersion": sdk_version,
    "DTPlatformBuild": sdk_build,
    "DTSDKName": f"{a.platform}{sdk_version}",
    "DTSDKBuild": sdk_build,
    "DTXcode": XCODE_VERSION,
    "DTXcodeBuild": XCODE_BUILD,
    "DTCompiler": "com.apple.compilers.llvm.clang.1_0",
    # Trove's cryptography is exempt (standard algorithms protecting the
    # user's own data), so TestFlight doesn't hold each build for the export
    # compliance question.
    "ITSAppUsesNonExemptEncryption": False,
    "NSFaceIDUsageDescription": "Trove uses Face ID to unlock a database you have already opened with its password.",
})
info.pop("UILaunchStoryboardName", None)

with open(a.partial, "rb") as f:
    info.update(plistlib.load(f))

with open(a.output, "wb") as f:
    plistlib.dump(info, f, fmt=plistlib.FMT_BINARY)
