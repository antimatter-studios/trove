#!/usr/bin/env bash
# Build the macOS universal Trove.app on Linux in the buildbox-apple image.
# The same steps run in the release pipeline (`buildbox run mac --in-container`):
# frontend build, Rust cross-compile for Apple silicon + Intel with
# cargo-zigbuild against the macOS SDK named by SDKROOT, lipo-style combine
# with rcodesign macho-universal-create, and apple-bundle for the .app.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
app_dir="$root/trove-app"
src_tauri="$app_dir/src-tauri"
: "${SDKROOT:?Set SDKROOT to a macOS SDK (use buildbox run mac / apple-sdk)}"
[ -d "$SDKROOT" ] || { echo "build-desktop-macos: no macOS SDK at $SDKROOT" >&2; exit 1; }

for tool in cargo cargo-zigbuild rcodesign apple-bundle node npm python3; do
    command -v "$tool" >/dev/null || { echo "build-desktop-macos: $tool not found; run in buildbox-apple" >&2; exit 1; }
done

cd "$app_dir"
npm ci --no-audit --no-fund
npm run build

cd "$src_tauri"
for target in aarch64-apple-darwin x86_64-apple-darwin; do
    cargo zigbuild --release --locked --bins --features tauri/custom-protocol --target "$target"
done

universal="$src_tauri/target/universal-apple-darwin/release/trove-desktop"
mkdir -p "$(dirname "$universal")"
rcodesign macho-universal-create --output "$universal" \
    "$src_tauri/target/aarch64-apple-darwin/release/trove-desktop" \
    "$src_tauri/target/x86_64-apple-darwin/release/trove-desktop"
chmod 755 "$universal"

version=${APP_VERSION:-$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$src_tauri/tauri.conf.json")}
out="$src_tauri/target/release/bundle/macos"
mkdir -p "$out"
apple-bundle --config "$src_tauri/tauri.conf.json" --out "$out" --version "$version" --executable "$universal"
