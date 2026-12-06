#!/usr/bin/env bash
# Runs the pure-logic iOS tests (ios/Tests) on macOS without an app or simulator,
# by wrapping SecureSignerCore.swift in a throwaway SwiftPM package.
# Key-generation attributes are checked against a real Secure Enclave when the Mac has one;
# biometric prompts and signing are covered by device tests (docs/TESTING.md).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IOS="$ROOT/packages/react-native/ios"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/Sources/SecureSigning" "$WORK/Tests/CoreTests"
cp "$IOS/SecureSignerCore.swift" "$WORK/Sources/SecureSigning/"
cp "$IOS"/Tests/*.swift "$WORK/Tests/CoreTests/"
cat > "$WORK/Package.swift" <<'SWIFT'
// swift-tools-version:5.9
import PackageDescription
let package = Package(
  name: "SecureSigning",
  platforms: [.macOS(.v13)],
  targets: [
    .target(name: "SecureSigning"),
    .testTarget(name: "CoreTests", dependencies: ["SecureSigning"]),
  ]
)
SWIFT
cd "$WORK" && swift test
