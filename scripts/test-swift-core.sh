#!/usr/bin/env bash
# Runs the pure-logic iOS tests (ios/Tests) on macOS without an app or simulator,
# by wrapping SecureSignerCore.swift in a throwaway SwiftPM package.
# The Secure Enclave / biometric paths are covered by device tests (docs/TESTING.md).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IOS="$ROOT/packages/expo-secure-signer/ios"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/Sources/ExpoSecureSigner" "$WORK/Tests/CoreTests"
cp "$IOS/SecureSignerCore.swift" "$WORK/Sources/ExpoSecureSigner/"
cp "$IOS"/Tests/*.swift "$WORK/Tests/CoreTests/"
cat > "$WORK/Package.swift" <<'SWIFT'
// swift-tools-version:5.9
import PackageDescription
let package = Package(
  name: "ExpoSecureSigner",
  platforms: [.macOS(.v13)],
  targets: [
    .target(name: "ExpoSecureSigner"),
    .testTarget(name: "CoreTests", dependencies: ["ExpoSecureSigner"]),
  ]
)
SWIFT
cd "$WORK" && swift test
