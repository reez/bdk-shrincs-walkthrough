#!/bin/bash
# Builds the Swift package in this folder from the shrincsnet-signer crate, the way bdk-ffi's
# build-xcframework-dev.sh builds bdk-swift: the Rust compiled for this Mac, the iPhone and the
# simulator, bundled as an xcframework next to the Swift file UniFFI writes.
#
# For this machine only. One architecture for the Mac and the simulator, and a debug build.
# Run from anywhere:  shrincsnet-signer/shrincsnet-signer-swift/build-xcframework.sh

set -euo pipefail

cd "$(dirname "$0")/../.."

LIB="shrincsnet_signer"
MODULE="ShrincsnetSigning"
FFI="${MODULE}FFI"
PACKAGE="shrincsnet-signer/shrincsnet-signer-swift"
SWIFT_OUT="${PACKAGE}/Sources/${MODULE}"
# Where cargo builds, which a setting of the user's can move.
TARGET="$(cargo metadata --locked --format-version 1 --no-deps | python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')"
STAGING="${TARGET}/${FFI}-staging"
HEADERS="${STAGING}/headers"

if [ "$(uname -m)" = "arm64" ]; then
    MAC_TARGET="aarch64-apple-darwin"
    IOS_SIM_TARGET="aarch64-apple-ios-sim"
else
    MAC_TARGET="x86_64-apple-darwin"
    IOS_SIM_TARGET="x86_64-apple-ios"
fi
IOS_DEVICE_TARGET="aarch64-apple-ios"

# The oldest systems the package says it runs on (Package.swift).
export IPHONEOS_DEPLOYMENT_TARGET="15.0"
export MACOSX_DEPLOYMENT_TARGET="12.0"

rustup target add "$MAC_TARGET" "$IOS_SIM_TARGET" "$IOS_DEVICE_TARGET"

for target in "$MAC_TARGET" "$IOS_SIM_TARGET" "$IOS_DEVICE_TARGET"; do
    cargo build --locked --package shrincsnet-signer --lib --target "$target"
done

# Everything is made in a folder of its own first. The package is only touched at the end, once
# all of it is there, so a step that fails leaves the last good package in place.
GENERATED="${STAGING}/generated"
rm -rf "$STAGING"
mkdir -p "$GENERATED" "${HEADERS}/${FFI}"

# UniFFI reads what to write from the compiled library: the Swift file, a C header and a module map.
cargo run --locked --package shrincsnet-signer --bin uniffi-bindgen -- generate \
    --library "${TARGET}/${MAC_TARGET}/debug/lib${LIB}.dylib" \
    --language swift \
    --out-dir "$GENERATED" \
    --no-format

# The header and the module map go into the xcframework, in a folder of their own, with the module
# map under the name Apple's tools look for.
cp "${GENERATED}/${FFI}.h" "${HEADERS}/${FFI}/"
cp "${GENERATED}/${FFI}.modulemap" "${HEADERS}/${FFI}/module.modulemap"

xcodebuild -create-xcframework \
    -library "${TARGET}/${MAC_TARGET}/debug/lib${LIB}.a" -headers "$HEADERS" \
    -library "${TARGET}/${IOS_DEVICE_TARGET}/debug/lib${LIB}.a" -headers "$HEADERS" \
    -library "${TARGET}/${IOS_SIM_TARGET}/debug/lib${LIB}.a" -headers "$HEADERS" \
    -output "${STAGING}/${FFI}.xcframework"

# The Swift file is the package's only source, and the script's to write: nothing else is kept there.
rm -rf "$SWIFT_OUT" "${PACKAGE}/${FFI}.xcframework"
mkdir -p "$SWIFT_OUT"
cp "${GENERATED}/${MODULE}.swift" "${SWIFT_OUT}/"
mv "${STAGING}/${FFI}.xcframework" "${PACKAGE}/"
rm -rf "$STAGING"

echo "Swift package: ${PACKAGE}"
