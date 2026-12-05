import CryptoKit
import ExpoModulesCore
import Foundation
import LocalAuthentication
import Security

struct CreateKeyArgs: Record {
  @Field var keyId: String = ""
  @Field var authPolicy: String = "biometry-current-set"
  @Field var hardware: String = "strongbox-preferred"
  @Field var attestationChallenge: String? = nil
  @Field var allowNonHardwareKey: Bool = false
}

struct SignArgs: Record {
  @Field var keyId: String = ""
  @Field var payload: String = ""
  @Field var promptMessage: String = ""
  @Field var promptTitle: String = ""
  @Field var cancelLabel: String = "Cancel"
}

/// Non-secret per-key metadata stored next to the key. Never contains key material.
private struct KeyMetadata: Codable {
  var version: Int = 1
  var authPolicy: String
  var domainStateHash: String?
}

public final class SecureSignerModule: Module {
  private let signLock = NSLock()
  private var signInFlight = false
  private static let metadataService = "expo-secure-signer.metadata"

  public func definition() -> ModuleDefinition {
    Name("SecureSigner")

    AsyncFunction("isAvailable") { () -> Bool in
      guard SecureEnclave.isAvailable else { return false }
      let ctx = LAContext()
      var error: NSError?
      if ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) { return true }
      // Hardware is present even if not enrolled or locked out.
      if let code = error.flatMap({ LAError.Code(rawValue: $0.code) }) {
        return code == .biometryNotEnrolled || code == .biometryLockout
      }
      return false
    }

    AsyncFunction("getCapabilities") { () -> [String: Any] in
      let ctx = LAContext()
      var error: NSError?
      let ok = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
      let code = error.flatMap { LAError.Code(rawValue: $0.code) }
      let available = ok || code == .biometryNotEnrolled || code == .biometryLockout
      let enrolled = ok || code == .biometryLockout
      let deviceSecure = LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil)
      return [
        "platform": "ios",
        "secureEnclaveAvailable": SecureEnclave.isAvailable,
        "strongBoxAvailable": false,
        "biometricAuthenticationAvailable": available,
        "biometricAuthenticationEnrolled": enrolled,
        "deviceSecure": deviceSecure,
      ]
    }

    AsyncFunction("createKey") { (args: CreateKeyArgs, promise: Promise) in
      self.run(promise) { try self.createKey(args) }
    }

    AsyncFunction("getKeyInfo") { (keyId: String, promise: Promise) in
      self.run(promise) { try self.keyInfo(keyId: keyId) }
    }

    AsyncFunction("hasKey") { (keyId: String, promise: Promise) in
      self.run(promise) {
        try self.requireValidKeyId(keyId)
        return try self.copyPrivateKey(keyId: keyId, context: nil) != nil
      }
    }

    AsyncFunction("deleteKey") { (keyId: String, promise: Promise) in
      self.run(promise) {
        try self.requireValidKeyId(keyId)
        try self.deleteKeyItems(keyId: keyId)
        return nil
      }
    }

    AsyncFunction("sign") { (args: SignArgs, promise: Promise) in
      self.sign(args, promise: promise)
    }
  }

  // MARK: - Helpers

  private func run(_ promise: Promise, _ body: () throws -> Any?) {
    do {
      promise.resolve(try body())
    } catch let e as SignerError {
      promise.reject(e.code.rawValue, e.jsMessage)
    } catch {
      promise.reject(SignerErrorCode.unknown.rawValue, "unexpected error")
    }
  }

  private func requireValidKeyId(_ keyId: String) throws {
    guard SecureSignerCore.isValidKeyId(keyId) else {
      throw SignerError(.invalidArgument, "keyId must match /^[A-Za-z0-9._-]{1,64}$/")
    }
  }

  private var bundleId: String { Bundle.main.bundleIdentifier ?? "unknown-bundle" }

  private func tag(_ keyId: String) -> Data {
    Data(SecureSignerCore.tagString(bundleId: bundleId, keyId: keyId).utf8)
  }

  private func privateKeyQuery(keyId: String) -> [String: Any] {
    [
      kSecClass as String: kSecClassKey,
      kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrApplicationTag as String: tag(keyId),
    ]
  }

  /// Returns the key reference without triggering authentication UI.
  private func copyPrivateKey(keyId: String, context: LAContext?) throws -> SecKey? {
    var query = privateKeyQuery(keyId: keyId)
    query[kSecReturnRef as String] = true
    let ctx = context ?? {
      let c = LAContext()
      c.interactionNotAllowed = true
      return c
    }()
    query[kSecUseAuthenticationContext as String] = ctx
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let item = item, CFGetTypeID(item) == SecKeyGetTypeID() else {
      throw SecureSignerCore.mapOSStatus(status, during: .lookup)
    }
    return (item as! SecKey)
  }

  private func isSecureEnclaveKey(keyId: String) throws -> Bool {
    var query = privateKeyQuery(keyId: keyId)
    query[kSecReturnAttributes as String] = true
    let ctx = LAContext()
    ctx.interactionNotAllowed = true
    query[kSecUseAuthenticationContext as String] = ctx
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    guard status == errSecSuccess, let attrs = item as? [String: Any] else {
      throw SecureSignerCore.mapOSStatus(status, during: .lookup)
    }
    return (attrs[kSecAttrTokenID as String] as? String) == (kSecAttrTokenIDSecureEnclave as String)
  }

  private func metadataQuery(keyId: String) -> [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: Self.metadataService,
      kSecAttrAccount as String: SecureSignerCore.tagString(bundleId: bundleId, keyId: keyId),
    ]
  }

  private func saveMetadata(_ meta: KeyMetadata, keyId: String) throws {
    SecItemDelete(metadataQuery(keyId: keyId) as CFDictionary)
    var query = metadataQuery(keyId: keyId)
    query[kSecValueData as String] = try JSONEncoder().encode(meta)
    query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    let status = SecItemAdd(query as CFDictionary, nil)
    guard status == errSecSuccess else { throw SecureSignerCore.mapOSStatus(status, during: .create) }
  }

  private func loadMetadata(keyId: String) throws -> KeyMetadata? {
    var query = metadataQuery(keyId: keyId)
    query[kSecReturnData as String] = true
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let data = item as? Data else {
      throw SecureSignerCore.mapOSStatus(status, during: .lookup)
    }
    return try? JSONDecoder().decode(KeyMetadata.self, from: data)
  }

  private func deleteKeyItems(keyId: String) throws {
    let s1 = SecItemDelete(privateKeyQuery(keyId: keyId) as CFDictionary)
    let s2 = SecItemDelete(metadataQuery(keyId: keyId) as CFDictionary)
    for s in [s1, s2] where s != errSecSuccess && s != errSecItemNotFound {
      throw SecureSignerCore.mapOSStatus(s, during: .lookup)
    }
  }

  private func publicKeySpkiBase64(_ privateKey: SecKey) throws -> String {
    guard let pub = SecKeyCopyPublicKey(privateKey) else {
      throw SignerError(.unknown, "could not derive public key")
    }
    var error: Unmanaged<CFError>?
    guard let raw = SecKeyCopyExternalRepresentation(pub, &error) as Data? else {
      throw SecureSignerCore.mapCFError(error?.takeRetainedValue(), during: .lookup)
    }
    return try SecureSignerCore.spki(fromX963: raw).base64EncodedString()
  }

  /// Checks biometric state before key use or creation. Returns the current domain-state hash.
  private func checkBiometrics(policy: AuthPolicy?) throws -> String? {
    let ctx = LAContext()
    var error: NSError?
    if !ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) {
      let mapped = SecureSignerCore.mapLAError(error ?? NSError(domain: LAError.errorDomain, code: LAError.Code.biometryNotAvailable.rawValue), policy: policy)
      // Lockout does not prevent key creation, and is reported at prompt time for signing.
      if mapped.code != .authenticationLockedOut { throw mapped }
    }
    return SecureSignerCore.domainStateHash(ctx.evaluatedPolicyDomainState)
  }

  // MARK: - createKey

  private func createKey(_ args: CreateKeyArgs) throws -> [String: Any] {
    try requireValidKeyId(args.keyId)
    guard let policy = AuthPolicy(rawValue: args.authPolicy) else {
      throw SignerError(.invalidArgument, "unknown authPolicy")
    }
    guard ["strongbox-required", "strongbox-preferred", "secure-hardware"].contains(args.hardware) else {
      throw SignerError(.invalidArgument, "unknown hardware preference")
    }
    // attestationChallenge is accepted for API symmetry; iOS has no Secure Enclave key attestation.

    if try copyPrivateKey(keyId: args.keyId, context: nil) != nil {
      throw SignerError(.keyAlreadyExists, "a key already exists for this keyId")
    }
    let domainStateHash = try checkBiometrics(policy: nil)

    let useSecureEnclave = SecureEnclave.isAvailable
    if !useSecureEnclave && !args.allowNonHardwareKey {
      throw SignerError(.secureHardwareUnavailable, "Secure Enclave is not available on this device")
    }

    var flags: SecAccessControlCreateFlags = [policy.accessControlFlag]
    if useSecureEnclave { flags.insert(.privateKeyUsage) }
    var acError: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
      kCFAllocatorDefault, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, flags, &acError)
    else {
      throw SecureSignerCore.mapCFError(acError?.takeRetainedValue(), during: .create)
    }

    var attributes: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits as String: 256,
      kSecPrivateKeyAttrs as String: [
        kSecAttrIsPermanent as String: true,
        kSecAttrApplicationTag as String: tag(args.keyId),
        kSecAttrAccessControl as String: access,
        kSecAttrCanSign as String: true,
        kSecAttrCanDecrypt as String: false,
        kSecAttrCanDerive as String: false,
      ] as [String: Any],
    ]
    if useSecureEnclave {
      attributes[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
    }

    var genError: Unmanaged<CFError>?
    // Fail closed: if Secure Enclave generation fails we do NOT retry in software.
    guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &genError) else {
      throw SecureSignerCore.mapCFError(genError?.takeRetainedValue(), during: .create)
    }

    do {
      let publicKey = try publicKeySpkiBase64(privateKey)
      try saveMetadata(KeyMetadata(authPolicy: policy.rawValue, domainStateHash: domainStateHash), keyId: args.keyId)
      return [
        "keyId": args.keyId,
        "publicKey": publicKey,
        "authPolicy": policy.rawValue,
        "hardwareBacked": useSecureEnclave,
        "securityLevel": useSecureEnclave ? "secure-enclave" : "software",
        "attestationChain": NSNull(),
      ]
    } catch {
      try? deleteKeyItems(keyId: args.keyId)
      throw error
    }
  }

  // MARK: - getKeyInfo

  private func keyInfo(keyId: String) throws -> [String: Any]? {
    try requireValidKeyId(keyId)
    guard let key = try copyPrivateKey(keyId: keyId, context: nil) else { return nil }
    guard let meta = try loadMetadata(keyId: keyId), AuthPolicy(rawValue: meta.authPolicy) != nil else {
      throw SignerError(.unknown, "key metadata is missing or corrupt; delete the key and re-enroll")
    }
    let se = try isSecureEnclaveKey(keyId: keyId)
    return [
      "keyId": keyId,
      "publicKey": try publicKeySpkiBase64(key),
      "authPolicy": meta.authPolicy,
      "hardwareBacked": se,
      "securityLevel": se ? "secure-enclave" : "software",
      "attestationChain": NSNull(),
    ]
  }

  // MARK: - sign

  private func sign(_ args: SignArgs, promise: Promise) {
    let fail: (SignerError) -> Void = { promise.reject($0.code.rawValue, $0.jsMessage) }

    guard SecureSignerCore.isValidKeyId(args.keyId) else {
      return fail(SignerError(.invalidArgument, "keyId must match /^[A-Za-z0-9._-]{1,64}$/"))
    }
    guard !args.promptMessage.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
      return fail(SignerError(.invalidArgument, "promptMessage is required"))
    }
    guard let payload = Data(base64Encoded: args.payload), !payload.isEmpty else {
      return fail(SignerError(.invalidArgument, "payload must be non-empty"))
    }
    guard payload.count <= SecureSignerCore.maxPayloadBytes else {
      return fail(SignerError(.payloadTooLarge, "payload is too large"))
    }

    signLock.lock()
    if signInFlight {
      signLock.unlock()
      return fail(SignerError(.authenticationInProgress, "another signing operation is in progress"))
    }
    signInFlight = true
    signLock.unlock()

    let finish: (Result<String, SignerError>) -> Void = { [weak self] result in
      if let self = self {
        self.signLock.lock()
        self.signInFlight = false
        self.signLock.unlock()
      }
      switch result {
      case .success(let sig): promise.resolve(sig)
      case .failure(let e): fail(e)
      }
    }

    let policy: AuthPolicy
    let isSE: Bool
    do {
      guard try copyPrivateKey(keyId: args.keyId, context: nil) != nil else {
        return finish(.failure(SignerError(.keyNotFound, "no key exists for this keyId")))
      }
      guard let meta = try loadMetadata(keyId: args.keyId), let p = AuthPolicy(rawValue: meta.authPolicy) else {
        return finish(.failure(SignerError(.unknown, "key metadata is missing or corrupt; delete the key and re-enroll")))
      }
      policy = p
      isSE = try isSecureEnclaveKey(keyId: args.keyId)
      let currentHash = try checkBiometrics(policy: policy)
      if policy == .biometryCurrentSet, let stored = meta.domainStateHash, let current = currentHash, stored != current {
        return finish(.failure(SignerError(.keyInvalidated, "biometric enrollment changed; the key is no longer usable")))
      }
    } catch let e as SignerError {
      return finish(.failure(e))
    } catch {
      return finish(.failure(SignerError(.unknown, "unexpected error")))
    }

    // A fresh context per signature, with no reuse window: every signature needs a new biometric match.
    let context = LAContext()
    context.touchIDAuthenticationAllowableReuseDuration = 0
    context.localizedFallbackTitle = ""
    context.localizedCancelTitle = args.cancelLabel

    let afterAuth: (Bool, Error?) -> Void = { [weak self] success, error in
      defer { context.invalidate() }
      guard let self = self else { return finish(.failure(SignerError(.unknown, "module was released"))) }
      guard success else {
        return finish(.failure(error.map { SecureSignerCore.mapLAError($0, policy: policy) }
          ?? SignerError(.authenticationFailed, "authentication failed")))
      }
      do {
        guard let key = try self.copyPrivateKey(keyId: args.keyId, context: context) else {
          return finish(.failure(SignerError(.keyNotFound, "no key exists for this keyId")))
        }
        let algorithm = SecKeyAlgorithm.ecdsaSignatureMessageX962SHA256
        guard SecKeyIsAlgorithmSupported(key, .sign, algorithm) else {
          return finish(.failure(SignerError(.signingFailed, "key does not support ECDSA-P256-SHA256")))
        }
        var sigError: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(key, algorithm, payload as CFData, &sigError) as Data? else {
          return finish(.failure(SecureSignerCore.mapCFError(sigError?.takeRetainedValue(), during: .sign, policy: policy)))
        }
        finish(.success(signature.base64EncodedString()))
      } catch let e as SignerError {
        finish(.failure(e))
      } catch {
        finish(.failure(SignerError(.signingFailed, "signing failed")))
      }
    }

    if isSE {
      var acError: Unmanaged<CFError>?
      guard let access = SecAccessControlCreateWithFlags(
        kCFAllocatorDefault, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
        [.privateKeyUsage, policy.accessControlFlag], &acError)
      else {
        return finish(.failure(SecureSignerCore.mapCFError(acError?.takeRetainedValue(), during: .sign)))
      }
      context.evaluateAccessControl(access, operation: .useKeySign, localizedReason: args.promptMessage, reply: afterAuth)
    } else {
      context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: args.promptMessage, reply: afterAuth)
    }
  }
}
