import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Stable error codes shared with JS (src/errors.ts). Never rename a case's raw value.
enum SignerErrorCode: String {
  case notAvailable = "NOT_AVAILABLE"
  case biometricsUnavailable = "BIOMETRICS_UNAVAILABLE"
  case biometricsNotEnrolled = "BIOMETRICS_NOT_ENROLLED"
  case passcodeNotSet = "PASSCODE_NOT_SET"
  case authenticationCancelled = "AUTHENTICATION_CANCELLED"
  case authenticationFailed = "AUTHENTICATION_FAILED"
  case authenticationLockedOut = "AUTHENTICATION_LOCKED_OUT"
  case authenticationInProgress = "AUTHENTICATION_IN_PROGRESS"
  case keyNotFound = "KEY_NOT_FOUND"
  case keyAlreadyExists = "KEY_ALREADY_EXISTS"
  case keyInvalidated = "KEY_INVALIDATED"
  case secureHardwareUnavailable = "SECURE_HARDWARE_UNAVAILABLE"
  case strongBoxUnavailable = "STRONGBOX_UNAVAILABLE"
  case deviceLocked = "DEVICE_LOCKED"
  case invalidArgument = "INVALID_ARGUMENT"
  case payloadTooLarge = "PAYLOAD_TOO_LARGE"
  case signingFailed = "SIGNING_FAILED"
  case unknown = "UNKNOWN"
}

struct SignerError: Error, Equatable {
  let code: SignerErrorCode
  let message: String
  let platform: String?

  init(_ code: SignerErrorCode, _ message: String, platform: String? = nil) {
    self.code = code
    self.message = message
    self.platform = platform
  }

  /// Message format parsed by toSecureSignerError() in JS. Never contains payloads, keys or key IDs.
  var jsMessage: String {
    guard let platform = platform else { return message }
    return "\(message) [platform:\(platform)]"
  }
}

enum AuthPolicy: String {
  case biometryCurrentSet = "biometry-current-set"
  case biometryAny = "biometry-any"

  var accessControlFlag: SecAccessControlCreateFlags {
    switch self {
    case .biometryCurrentSet: return .biometryCurrentSet
    case .biometryAny: return .biometryAny
    }
  }
}

enum SecureSignerCore {
  static let maxPayloadBytes = 16 * 1024

  /// DER prefix of a P-256 SubjectPublicKeyInfo:
  /// SEQUENCE { SEQUENCE { OID ecPublicKey, OID prime256v1 }, BIT STRING (0 unused bits) ... }
  static let p256SpkiHeader: [UInt8] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
    0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
  ]

  /// Converts the X9.63 uncompressed point returned by SecKeyCopyExternalRepresentation into DER SPKI.
  static func spki(fromX963 raw: Data) throws -> Data {
    guard raw.count == 65, raw.first == 0x04 else {
      throw SignerError(.unknown, "unexpected public key representation")
    }
    return Data(p256SpkiHeader) + raw
  }

  static func isValidKeyId(_ keyId: String) -> Bool {
    guard (1...64).contains(keyId.utf8.count) else { return false }
    return keyId.utf8.allSatisfy { b in
      (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5A) || (b >= 0x61 && b <= 0x7A) || b == 0x2E || b == 0x5F || b == 0x2D
    }
  }

  /// Attributes for SecKeyCreateRandomKey. Kept here (not in the module) so the
  /// exact dictionary can be exercised against a real Secure Enclave in tests.
  ///
  /// Secure Enclave keys reject `kSecAttrCanDerive: false` with errSecParam
  /// ("sepkey: drve requires '1' value when present"), so it is only set for
  /// software keys. This does not widen what the key can do: the access control
  /// (`.privateKeyUsage` + biometry) gates every private-key operation, and the
  /// module exposes signing only.
  static func keyGenerationAttributes(
    tag: Data, access: SecAccessControl, secureEnclave: Bool, permanent: Bool = true
  ) -> [String: Any] {
    var privateAttrs: [String: Any] = [
      kSecAttrIsPermanent as String: permanent,
      kSecAttrApplicationTag as String: tag,
      kSecAttrAccessControl as String: access,
      kSecAttrCanSign as String: true,
      kSecAttrCanDecrypt as String: false,
    ]
    var attributes: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits as String: 256,
    ]
    if secureEnclave {
      attributes[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
    } else {
      privateAttrs[kSecAttrCanDerive as String] = false
    }
    attributes[kSecPrivateKeyAttrs as String] = privateAttrs
    return attributes
  }

  static func tagString(bundleId: String, keyId: String) -> String {
    "\(bundleId).secure-signing.\(keyId)"
  }

  /// Hash of the biometric enrollment state. Not secret; used to detect enrollment changes deterministically.
  static func domainStateHash(_ state: Data?) -> String? {
    guard let state = state, !state.isEmpty else { return nil }
    return SHA256.hash(data: state).map { String(format: "%02x", $0) }.joined()
  }

  static func mapLAError(_ error: Error, policy: AuthPolicy? = nil) -> SignerError {
    let ns = error as NSError
    guard ns.domain == LAError.errorDomain, let code = LAError.Code(rawValue: ns.code) else {
      return SignerError(.unknown, "authentication error", platform: "\(ns.domain).\(ns.code)")
    }
    let p = "LAError.\(ns.code)"
    switch code {
    case .userCancel, .appCancel, .systemCancel, .userFallback:
      return SignerError(.authenticationCancelled, "authentication was cancelled", platform: p)
    case .authenticationFailed:
      return SignerError(.authenticationFailed, "biometric authentication failed", platform: p)
    case .biometryLockout:
      return SignerError(.authenticationLockedOut, "biometrics are locked out; unlock the device with the passcode", platform: p)
    case .biometryNotEnrolled:
      if policy == .biometryCurrentSet {
        return SignerError(.keyInvalidated, "biometric enrollment changed; the key is no longer usable", platform: p)
      }
      return SignerError(.biometricsNotEnrolled, "no biometrics are enrolled", platform: p)
    case .biometryNotAvailable:
      return SignerError(.biometricsUnavailable, "biometric authentication is not available", platform: p)
    case .passcodeNotSet:
      return SignerError(.passcodeNotSet, "device passcode is not set", platform: p)
    case .notInteractive:
      return SignerError(.authenticationCancelled, "authentication UI could not be shown", platform: p)
    default:
      return SignerError(.unknown, "authentication error", platform: p)
    }
  }

  enum Operation { case create, lookup, sign }

  static func mapOSStatus(_ status: OSStatus, during op: Operation) -> SignerError {
    let p = "OSStatus.\(status)"
    switch status {
    case errSecUserCanceled:
      return SignerError(.authenticationCancelled, "authentication was cancelled", platform: p)
    case errSecAuthFailed:
      return SignerError(.authenticationFailed, "authentication failed", platform: p)
    case errSecInteractionNotAllowed:
      return SignerError(.deviceLocked, "the key is not accessible while the device is locked", platform: p)
    case errSecItemNotFound:
      return SignerError(.keyNotFound, "no key exists for this keyId", platform: p)
    case errSecDuplicateItem:
      return SignerError(.keyAlreadyExists, "a key already exists for this keyId", platform: p)
    case errSecNotAvailable, errSecUnimplemented:
      return op == .create
        ? SignerError(.secureHardwareUnavailable, "secure hardware is not available", platform: p)
        : SignerError(.unknown, "keychain unavailable", platform: p)
    default:
      switch op {
      case .sign: return SignerError(.signingFailed, "signing failed", platform: p)
      case .create: return SignerError(.unknown, "key generation failed", platform: p)
      case .lookup: return SignerError(.unknown, "keychain lookup failed", platform: p)
      }
    }
  }

  /// Maps a CFError from SecKey* APIs, which may carry either an OSStatus or an LAError.
  static func mapCFError(_ error: Error?, during op: Operation, policy: AuthPolicy? = nil) -> SignerError {
    guard let ns = error as NSError? else {
      return op == .sign ? SignerError(.signingFailed, "signing failed") : SignerError(.unknown, "operation failed")
    }
    if ns.domain == LAError.errorDomain { return mapLAError(ns, policy: policy) }
    if ns.domain == NSOSStatusErrorDomain { return mapOSStatus(OSStatus(ns.code), during: op) }
    return op == .sign
      ? SignerError(.signingFailed, "signing failed", platform: "\(ns.domain).\(ns.code)")
      : SignerError(.unknown, "operation failed", platform: "\(ns.domain).\(ns.code)")
  }
}
