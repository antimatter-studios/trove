#!/usr/bin/env bash
# Build Trove for iOS without Xcode.
#
# Runs in the buildbox-apple-swift image on any host (Linux x86-64 or arm64, or
# Docker on a Mac), with xtool's Darwin SDK installed as the `darwin` Swift SDK.
# It does what `tauri ios build` does through Xcode:
#
#   1. builds the frontend (embedded with tauri/custom-protocol);
#   2. builds the Rust app as a static library;
#   3. builds Tauri's Swift package and every plugin's ios/ package (tauri-build
#      only does this on a macOS host, and skips it silently elsewhere);
#   4. links them with gen/apple's main.mm into the app executable;
#   5. compiles the app icon (dine-accord in place of actool) and writes
#      Info.plist (gen/apple/project.yml's XcodeGen step).
#
# The result is an unsigned Trove.app; scripts/ios/sign.sh signs it and makes
# the .ipa. On a Mac with Xcode, `npm run tauri ios build` still works as usual.
#
# Environment:
#   IOS_PLATFORM   device (default) or simulator
#   BUILD_NUMBER   CFBundleVersion (default: the app version)
#   OUT            output folder (default: trove-app/build/ios/<platform>)
set -euo pipefail

app_dir=$(cd "$(dirname "$0")/../.." && pwd)
src_tauri=$app_dir/src-tauri
gen=$src_tauri/gen/apple
platform=${IOS_PLATFORM:-device}
out=${OUT:-$app_dir/build/ios/$platform}
min_ios=15.0

# Pinned tools that are not in the image yet, installed once into the Cargo
# home (a cache volume under buildbox).
rust_toolchain=1.100.1
accord_rev=405ddf992c5837e55b51b41cb742f165e1bfe378 # dine-accord v2.4.0

case $platform in
  device)
    rust_target=aarch64-apple-ios swift_triple=arm64-apple-ios clang_target=arm64-apple-ios$min_ios
    sdk_platform=iPhoneOS sdk_name=iphoneos clang_rt=libclang_rt.ios.a ;;
  simulator)
    rust_target=aarch64-apple-ios-sim swift_triple=arm64-apple-ios-simulator clang_target=arm64-apple-ios$min_ios-simulator
    sdk_platform=iPhoneSimulator sdk_name=iphonesimulator clang_rt=libclang_rt.iossim.a ;;
  *) echo "IOS_PLATFORM must be device or simulator, not '$platform'" >&2; exit 2 ;;
esac

darwin=$HOME/.swiftpm/swift-sdks/darwin.artifactbundle
sdk=$darwin/Developer/Platforms/$sdk_platform.platform/Developer/SDKs/$sdk_platform.sdk
toolchain=$darwin/Developer/Toolchains/XcodeDefault.xctoolchain
[ -d "$sdk" ] || { echo "No $sdk_platform SDK at $sdk: install the apple-sdk-xtool-linux-<arch> package with 'xtool sdk install'" >&2; exit 1; }
clang_dir=$(ls -d "$toolchain"/usr/lib/clang/* | sort -V | tail -1)

step() { printf '\n==> %s\n' "$*"; }

step "Tools"
export CARGO_HOME=${CARGO_HOME:-$HOME/.cargo} RUSTUP_HOME=${RUSTUP_HOME:-$HOME/.rustup}
export PATH=$CARGO_HOME/bin:$PATH
# The image has clang but no `cc`: host-side Rust (build scripts, proc macros,
# the tools below) links with clang.
host_linker_var=CARGO_TARGET_$(uname -m | tr a-z A-Z)_UNKNOWN_LINUX_GNU_LINKER
export "$host_linker_var=clang" CC=clang CXX=clang++
if ! command -v rustup >/dev/null; then
  host=$(uname -m)-unknown-linux-gnu
  tmp=$(mktemp -d)
  curl -fsSL -o "$tmp/rustup-init" "https://static.rust-lang.org/rustup/dist/$host/rustup-init"
  echo "$(curl -fsSL "https://static.rust-lang.org/rustup/dist/$host/rustup-init.sha256" | cut -d' ' -f1)  $tmp/rustup-init" | sha256sum --check --quiet
  chmod +x "$tmp/rustup-init"
  "$tmp/rustup-init" -y -q --no-modify-path --profile minimal --default-toolchain none
  rm -rf "$tmp"
fi
rustup toolchain install "$rust_toolchain" --profile minimal --target "$rust_target" >/dev/null
export RUSTUP_TOOLCHAIN=$rust_toolchain
if ! command -v accord >/dev/null || [ "$(cat "$CARGO_HOME/.accord-rev" 2>/dev/null)" != "$accord_rev" ]; then
  CARGO_TARGET_DIR=$(mktemp -d) cargo install --quiet --locked --force \
    --git https://github.com/MiloLug/dine-accord --rev "$accord_rev" --root "$CARGO_HOME"
  echo "$accord_rev" > "$CARGO_HOME/.accord-rev"
fi
# Answers the xcrun questions build scripts ask, from xtool's SDK.
mkdir -p "$out/tools"
cat > "$out/tools/xcrun" <<EOF
#!/bin/sh
case "\$*" in
  *--show-sdk-path*) echo "$sdk" ;;
  *--show-sdk-version*) python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["Version"])' "$sdk/SDKSettings.json" ;;
  *) echo "xcrun shim: unsupported: \$*" >&2; exit 1 ;;
esac
EOF
chmod +x "$out/tools/xcrun"
export PATH=$out/tools:$PATH

step "Frontend"
(cd "$app_dir" && npm ci --no-audit --no-fund && npm run build)

step "Rust ($rust_target)"
target_env=$(echo "$rust_target" | tr a-z- A-Z_)
export "CC_${rust_target//-/_}=clang" "CXX_${rust_target//-/_}=clang++" "AR_${rust_target//-/_}=llvm-ar"
export "CFLAGS_${rust_target//-/_}=-target $clang_target -isysroot $sdk"
export "CXXFLAGS_${rust_target//-/_}=-target $clang_target -isysroot $sdk"
export "CARGO_TARGET_${target_env}_LINKER=clang"
export SDKROOT=$sdk IPHONEOS_DEPLOYMENT_TARGET=$min_ios
(cd "$src_tauri" && cargo rustc --lib --release --locked --features tauri/custom-protocol \
  --target "$rust_target" --crate-type staticlib)
rust_lib=$(cargo metadata --manifest-path "$src_tauri/Cargo.toml" --format-version 1 --no-deps |
  python3 -c 'import json,sys; m=json.load(sys.stdin); print(m["target_directory"])')/$rust_target/release/libtrove_app_lib.a
[ -f "$rust_lib" ] || { echo "Rust static library not found at $rust_lib" >&2; exit 1; }

step "Swift packages"
# Tauri's own package, plus the ios/ package of every crate in the iOS build
# graph that ships one (the Tauri plugins).
cargo metadata --manifest-path "$src_tauri/Cargo.toml" --format-version 1 --locked \
    --filter-platform "$rust_target" > "$out/metadata.json"
python3 - "$out/metadata.json" > "$out/swift-packages" <<'EOF'
import json, os, sys
meta = json.load(open(sys.argv[1]))
used = {n["id"] for n in meta["resolve"]["nodes"]}
tauri_api = None
plugins = []
for p in meta["packages"]:
    if p["id"] not in used:
        continue
    d = os.path.dirname(p["manifest_path"])
    if p["name"] == "tauri" and os.path.isfile(os.path.join(d, "mobile/ios-api/Package.swift")):
        tauri_api = os.path.join(d, "mobile/ios-api")
    elif os.path.isfile(os.path.join(d, "ios/Package.swift")):
        plugins.append(d)
if not tauri_api:
    sys.exit("tauri's mobile/ios-api package not found in the build graph")
print(f"{tauri_api}\t-")
for d in sorted(plugins):
    print(f"{d}/ios\t{tauri_api}")
EOF
swift_libs=()
while IFS=$'\t' read -r pkg api; do
  # Each plugin's Package.swift refers to Tauri's package as ../.tauri/tauri-api.
  [ "$api" = - ] || { mkdir -p "$pkg/../.tauri"; ln -sfn "$api" "$pkg/../.tauri/tauri-api"; }
  name=$(basename "$(dirname "$pkg")")
  [ "$api" = - ] && name=tauri-api
  build=$out/swift/$name
  echo "  $name"
  (cd "$pkg" && env -u SDKROOT PATH="$darwin/toolset/bin:$PATH" \
     XCODE_EXTRA_PLATFORM_FOLDERS="$darwin/Developer/Platforms" swift build -c release \
     --swift-sdk darwin --triple "$swift_triple" --toolset "$darwin/toolset-swb.json" \
     --build-path "$build" 2>&1 | grep -E 'error:|warning: unable|Build complete' || true)
  while IFS= read -r lib; do swift_libs+=("$lib"); done < <(find "$build" -path "*Release-$sdk_name/lib*.a" -type f)
done < "$out/swift-packages"
[ ${#swift_libs[@]} -gt 0 ] || { echo "No Swift libraries were built" >&2; exit 1; }

step "Link"
bundle=$out/Trove.app
rm -rf "$bundle"; mkdir -p "$bundle"
frameworks=$(python3 - "$gen/project.yml" <<'EOF'
import re, sys
print(" ".join(f"-framework {m}" for m in re.findall(r"- sdk: (\w+)\.framework", open(sys.argv[1]).read())))
EOF
)
# Foundation is linked implicitly by Xcode; LocalAuthentication backs Face ID.
clang++ -target "$clang_target" -isysroot "$sdk" -resource-dir "$clang_dir" -fobjc-arc \
  -B "$darwin/toolset/bin" -fuse-ld=lld -I "$gen/Sources/trove-app" "$gen/Sources/trove-app/main.mm" \
  "$rust_lib" "${swift_libs[@]}" \
  -L"$sdk/usr/lib/swift" -L"$toolchain/usr/lib/swift/$sdk_name" -Wl,-rpath,/usr/lib/swift \
  -framework Foundation -framework LocalAuthentication $frameworks \
  "$clang_dir/lib/darwin/$clang_rt" -o "$bundle/Trove"

step "Icon and Info.plist"
accord --compile "$bundle" --platform "$sdk_name" --minimum-deployment-target "$min_ios" \
  --app-icon AppIcon --target-device iphone --target-device ipad \
  --output-partial-info-plist "$out/partial.plist" "$gen/Assets.xcassets" >/dev/null
python3 "$app_dir/scripts/ios/info_plist.py" --app-dir "$app_dir" --sdk "$sdk" --platform "$sdk_name" \
  --min-ios "$min_ios" --build-number "${BUILD_NUMBER:-}" --partial "$out/partial.plist" \
  --output "$bundle/Info.plist"
printf 'APPL????' > "$bundle/PkgInfo"

step "Done"
echo "$bundle (unsigned)"
