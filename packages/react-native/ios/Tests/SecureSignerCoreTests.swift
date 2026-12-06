import CryptoKit
import LocalAuthentication
import Security
import XCTest

@testable import SecureSigning

/// Pure-logic tests. Hardware tests (Secure Enclave generation, biometric prompt)
/// live in the example app's device E2E suite; see docs/TESTING.md.
final class SecureSignerCoreTests: XCTestCase {
  func testSpkiHeaderWrapsX963Point() throws {
    var raw = Data([0x04])
    raw.append(Data(repeating: 0xAB, count: 64))
    let spki = try SecureSignerCore.spki(fromX963: raw)
    XCTAssertEqual(spki.count, 91)
    XCTAssertEqual(Array(spki.prefix(26)), SecureSignerCore.p256SpkiHeader)
    XCTAssertEqual(spki.suffix(65), raw)
  }

  func testSpkiRejectsCompressedOrWrongLength() {
    XCTAssertThrowsError(try SecureSignerCore.spki(fromX963: Data([0x02] + [UInt8](repeating: 1, count: 32))))
    XCTAssertThrowsError(try SecureSignerCore.spki(fromX963: Data(repeating: 4, count: 64)))
  }

  /// Software P-256 key (not Secure Enclave) to check the SPKI conversion against the Security framework.
  func testSpkiMatchesSecurityFrameworkKeyAndSignatureIsDer() throws {
    let attrs: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits as String: 256,
    ]
    var error: Unmanaged<CFError>?
    let priv = try XCTUnwrap(SecKeyCreateRandomKey(attrs as CFDictionary, &error))
    let pub = try XCTUnwrap(SecKeyCopyPublicKey(priv))
    let raw = try XCTUnwrap(SecKeyCopyExternalRepresentation(pub, &error) as Data?)
    let spki = try SecureSignerCore.spki(fromX963: raw)
    XCTAssertEqual(spki.first, 0x30)

    let msg = Data("secure-signing/test\n".utf8)
    let sig = try XCTUnwrap(SecKeyCreateSignature(priv, .ecdsaSignatureMessageX962SHA256, msg as CFData, &error) as Data?)
    XCTAssertEqual(sig.first, 0x30, "signature must be DER SEQUENCE")
    XCTAssertTrue(SecKeyVerifySignature(pub, .ecdsaSignatureMessageX962SHA256, msg as CFData, sig as CFData, &error))
  }

  func testKeyIdValidation() {
    XCTAssertTrue(SecureSignerCore.isValidKeyId("device-1.approval_key"))
    XCTAssertFalse(SecureSignerCore.isValidKeyId(""))
    XCTAssertFalse(SecureSignerCore.isValidKeyId(String(repeating: "a", count: 65)))
    XCTAssertFalse(SecureSignerCore.isValidKeyId("bad/id"))
    XCTAssertFalse(SecureSignerCore.isValidKeyId("ключ"))
  }

  func testLAErrorMapping() {
    func map(_ c: LAError.Code, _ p: AuthPolicy? = nil) -> SignerErrorCode {
      SecureSignerCore.mapLAError(NSError(domain: LAError.errorDomain, code: c.rawValue), policy: p).code
    }
    XCTAssertEqual(map(.userCancel), .authenticationCancelled)
    XCTAssertEqual(map(.systemCancel), .authenticationCancelled)
    XCTAssertEqual(map(.appCancel), .authenticationCancelled)
    XCTAssertEqual(map(.authenticationFailed), .authenticationFailed)
    XCTAssertEqual(map(.biometryLockout), .authenticationLockedOut)
    XCTAssertEqual(map(.biometryNotEnrolled), .biometricsNotEnrolled)
    XCTAssertEqual(map(.biometryNotEnrolled, .biometryCurrentSet), .keyInvalidated)
    XCTAssertEqual(map(.biometryNotAvailable), .biometricsUnavailable)
    XCTAssertEqual(map(.passcodeNotSet), .passcodeNotSet)
  }

  func testOSStatusMapping() {
    XCTAssertEqual(SecureSignerCore.mapOSStatus(errSecUserCanceled, during: .sign).code, .authenticationCancelled)
    XCTAssertEqual(SecureSignerCore.mapOSStatus(errSecAuthFailed, during: .sign).code, .authenticationFailed)
    XCTAssertEqual(SecureSignerCore.mapOSStatus(errSecInteractionNotAllowed, during: .sign).code, .deviceLocked)
    XCTAssertEqual(SecureSignerCore.mapOSStatus(errSecItemNotFound, during: .sign).code, .keyNotFound)
    XCTAssertEqual(SecureSignerCore.mapOSStatus(errSecUnimplemented, during: .create).code, .secureHardwareUnavailable)
    XCTAssertEqual(SecureSignerCore.mapOSStatus(-1, during: .sign).code, .signingFailed)
  }

  func testErrorMessagesCarryPlatformSuffix() {
    let e = SignerError(.authenticationCancelled, "cancelled", platform: "LAError.-2")
    XCTAssertEqual(e.jsMessage, "cancelled [platform:LAError.-2]")
  }

  func testDomainStateHash() {
    XCTAssertNil(SecureSignerCore.domainStateHash(nil))
    XCTAssertNil(SecureSignerCore.domainStateHash(Data()))
    let a = SecureSignerCore.domainStateHash(Data([1, 2, 3]))
    XCTAssertEqual(a?.count, 64)
    XCTAssertNotEqual(a, SecureSignerCore.domainStateHash(Data([1, 2, 4])))
  }

  // MARK: key generation attributes

  private func accessControl(_ flags: SecAccessControlCreateFlags) throws -> SecAccessControl {
    var error: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
      nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, flags, &error)
    else { throw error!.takeRetainedValue() as Error }
    return access
  }

  func testSoftwareKeyAttributesForbidDeriveAndDecrypt() throws {
    let attrs = SecureSignerCore.keyGenerationAttributes(
      tag: Data("test.software".utf8), access: try accessControl([]), secureEnclave: false, permanent: false)
    let priv = try XCTUnwrap(attrs[kSecPrivateKeyAttrs as String] as? [String: Any])
    XCTAssertNil(attrs[kSecAttrTokenID as String])
    XCTAssertEqual(priv[kSecAttrCanDerive as String] as? Bool, false)
    XCTAssertEqual(priv[kSecAttrCanDecrypt as String] as? Bool, false)
    XCTAssertEqual(priv[kSecAttrCanSign as String] as? Bool, true)
    var error: Unmanaged<CFError>?
    XCTAssertNotNil(SecKeyCreateRandomKey(attrs as CFDictionary, &error), "\(String(describing: error?.takeRetainedValue()))")
  }

  private func generateSecureEnclaveKey(_ flags: SecAccessControlCreateFlags, tag: String) throws {
    let attrs = SecureSignerCore.keyGenerationAttributes(
      tag: Data(tag.utf8), access: try accessControl(flags), secureEnclave: true, permanent: false)
    let priv = try XCTUnwrap(attrs[kSecPrivateKeyAttrs as String] as? [String: Any])
    XCTAssertNil(priv[kSecAttrCanDerive as String])
    var error: Unmanaged<CFError>?
    guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &error) else {
      return XCTFail("Secure Enclave key generation failed: \(error!.takeRetainedValue())")
    }
    let publicKey = try XCTUnwrap(SecKeyCopyPublicKey(key))
    let raw = try XCTUnwrap(SecKeyCopyExternalRepresentation(publicKey, nil) as Data?)
    XCTAssertEqual(try SecureSignerCore.spki(fromX963: raw).count, 91)
  }

  /// Regression: the Secure Enclave rejects kSecAttrCanDerive=false with errSecParam (-50).
  /// The parameter check happens regardless of the biometric flag, so this runs on any Mac
  /// with a Secure Enclave, including CI runners without enrolled biometrics.
  func testSecureEnclaveAcceptsGenerationAttributes() throws {
    try XCTSkipUnless(SecureEnclave.isAvailable, "no Secure Enclave on this machine")
    try generateSecureEnclaveKey([.privateKeyUsage], tag: "test.secure-enclave")
  }

  /// Same, with the production biometric policy. Needs enrolled biometrics (Touch ID);
  /// without them generation fails with errSecAuthFailed, so it is skipped.
  func testSecureEnclaveAcceptsGenerationAttributesWithBiometryCurrentSet() throws {
    try XCTSkipUnless(SecureEnclave.isAvailable, "no Secure Enclave on this machine")
    var laError: NSError?
    try XCTSkipUnless(
      LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &laError),
      "no enrolled biometrics on this machine")
    try generateSecureEnclaveKey([.privateKeyUsage, .biometryCurrentSet], tag: "test.secure-enclave.bio")
  }
}
