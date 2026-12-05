package expo.modules.securesigner

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt

/** Stable error codes shared with JS (src/errors.ts). Never change a value. */
enum class SignerErrorCode(val value: String) {
  NOT_AVAILABLE("NOT_AVAILABLE"),
  BIOMETRICS_UNAVAILABLE("BIOMETRICS_UNAVAILABLE"),
  BIOMETRICS_NOT_ENROLLED("BIOMETRICS_NOT_ENROLLED"),
  PASSCODE_NOT_SET("PASSCODE_NOT_SET"),
  AUTHENTICATION_CANCELLED("AUTHENTICATION_CANCELLED"),
  AUTHENTICATION_FAILED("AUTHENTICATION_FAILED"),
  AUTHENTICATION_LOCKED_OUT("AUTHENTICATION_LOCKED_OUT"),
  AUTHENTICATION_IN_PROGRESS("AUTHENTICATION_IN_PROGRESS"),
  KEY_NOT_FOUND("KEY_NOT_FOUND"),
  KEY_ALREADY_EXISTS("KEY_ALREADY_EXISTS"),
  KEY_INVALIDATED("KEY_INVALIDATED"),
  SECURE_HARDWARE_UNAVAILABLE("SECURE_HARDWARE_UNAVAILABLE"),
  STRONGBOX_UNAVAILABLE("STRONGBOX_UNAVAILABLE"),
  DEVICE_LOCKED("DEVICE_LOCKED"),
  ACTIVITY_UNAVAILABLE("ACTIVITY_UNAVAILABLE"),
  INVALID_ARGUMENT("INVALID_ARGUMENT"),
  PAYLOAD_TOO_LARGE("PAYLOAD_TOO_LARGE"),
  SIGNING_FAILED("SIGNING_FAILED"),
  UNKNOWN("UNKNOWN"),
}

/** Never put payloads, key IDs or key material in [message]. */
class SignerException(
  val code: SignerErrorCode,
  message: String,
  val platform: String? = null,
  cause: Throwable? = null,
) : Exception(message, cause) {
  val jsMessage: String get() = if (platform != null) "$message [platform:$platform]" else (message ?: "")
}

enum class AuthPolicy(val value: String) {
  BIOMETRY_CURRENT_SET("biometry-current-set"),
  BIOMETRY_ANY("biometry-any");

  companion object {
    fun from(v: String): AuthPolicy =
      values().firstOrNull { it.value == v }
        ?: throw SignerException(SignerErrorCode.INVALID_ARGUMENT, "unknown authPolicy")
  }
}

enum class HardwarePreference(val value: String) {
  STRONGBOX_REQUIRED("strongbox-required"),
  STRONGBOX_PREFERRED("strongbox-preferred"),
  SECURE_HARDWARE("secure-hardware");

  companion object {
    fun from(v: String): HardwarePreference =
      values().firstOrNull { it.value == v }
        ?: throw SignerException(SignerErrorCode.INVALID_ARGUMENT, "unknown hardware preference")
  }
}

enum class StrongBoxPlan { STRONGBOX_ONLY, STRONGBOX_THEN_TEE, TEE_ONLY }

/** Reported security level, matching the JS `SecurityLevel` union. */
enum class SecurityLevelName(val value: String) {
  STRONGBOX("strongbox"),
  TEE("tee"),
  SOFTWARE("software"),
  UNKNOWN("unknown"),
}

object SignerPolicy {
  const val MAX_PAYLOAD_BYTES = 16 * 1024
  const val MAX_CHALLENGE_BYTES = 128
  const val ALIAS_PREFIX = "expo-secure-signer."
  private val KEY_ID = Regex("^[A-Za-z0-9._-]{1,64}$")

  // android.security.keystore.KeyProperties.SECURITY_LEVEL_* (API 31). Duplicated so this file is JVM-testable.
  const val LEVEL_UNKNOWN = -2
  const val LEVEL_UNKNOWN_SECURE = -1
  const val LEVEL_SOFTWARE = 0
  const val LEVEL_TRUSTED_ENVIRONMENT = 1
  const val LEVEL_STRONGBOX = 2

  fun isValidKeyId(keyId: String): Boolean = KEY_ID.matches(keyId)

  fun requireValidKeyId(keyId: String) {
    if (!isValidKeyId(keyId)) {
      throw SignerException(SignerErrorCode.INVALID_ARGUMENT, "keyId must match /^[A-Za-z0-9._-]{1,64}$/")
    }
  }

  fun alias(keyId: String): String = ALIAS_PREFIX + keyId

  /** Decide how to request StrongBox. StrongBox needs API 28+ and the FEATURE_STRONGBOX_KEYSTORE feature. */
  fun strongBoxPlan(pref: HardwarePreference, sdkInt: Int, hasStrongBoxFeature: Boolean): StrongBoxPlan {
    val supported = sdkInt >= 28 && hasStrongBoxFeature
    return when (pref) {
      HardwarePreference.STRONGBOX_REQUIRED ->
        if (supported) StrongBoxPlan.STRONGBOX_ONLY
        else throw SignerException(SignerErrorCode.STRONGBOX_UNAVAILABLE, "StrongBox is not available on this device")
      HardwarePreference.STRONGBOX_PREFERRED -> if (supported) StrongBoxPlan.STRONGBOX_THEN_TEE else StrongBoxPlan.TEE_ONLY
      HardwarePreference.SECURE_HARDWARE -> StrongBoxPlan.TEE_ONLY
    }
  }

  /**
   * Classify a generated key. [securityLevel] is KeyInfo.getSecurityLevel() on API 31+ (else null);
   * [insideSecureHardware] is KeyInfo.isInsideSecureHardware() (used below API 31);
   * [requestedStrongBox] is true when generation succeeded with setIsStrongBoxBacked(true).
   */
  fun classify(securityLevel: Int?, insideSecureHardware: Boolean, requestedStrongBox: Boolean): SecurityLevelName {
    if (securityLevel != null) {
      return when (securityLevel) {
        LEVEL_STRONGBOX -> SecurityLevelName.STRONGBOX
        LEVEL_TRUSTED_ENVIRONMENT -> SecurityLevelName.TEE
        LEVEL_SOFTWARE -> SecurityLevelName.SOFTWARE
        else -> SecurityLevelName.UNKNOWN // LEVEL_UNKNOWN_SECURE / LEVEL_UNKNOWN
      }
    }
    if (!insideSecureHardware) return SecurityLevelName.SOFTWARE
    // Below API 31 we cannot distinguish TEE from StrongBox via KeyInfo; only trust what we requested.
    return if (requestedStrongBox) SecurityLevelName.STRONGBOX else SecurityLevelName.UNKNOWN
  }

  /** `true`, `false`, or null for "unknown". */
  fun hardwareBacked(securityLevel: Int?, insideSecureHardware: Boolean): Boolean? {
    if (securityLevel != null) {
      return when (securityLevel) {
        LEVEL_STRONGBOX, LEVEL_TRUSTED_ENVIRONMENT, LEVEL_UNKNOWN_SECURE -> true
        LEVEL_SOFTWARE -> false
        else -> null
      }
    }
    return insideSecureHardware
  }

  /** Throws if a freshly generated key does not meet the caller's requirements. The caller deletes the key. */
  fun enforceGeneratedKey(
    level: SecurityLevelName,
    hardwareBacked: Boolean?,
    pref: HardwarePreference,
    allowNonHardwareKey: Boolean,
  ) {
    if (hardwareBacked != true && !allowNonHardwareKey) {
      throw SignerException(
        SignerErrorCode.SECURE_HARDWARE_UNAVAILABLE,
        "key is not confirmed to be in secure hardware",
        platform = "securityLevel=${level.value}",
      )
    }
    if (pref == HardwarePreference.STRONGBOX_REQUIRED && level != SecurityLevelName.STRONGBOX) {
      throw SignerException(SignerErrorCode.STRONGBOX_UNAVAILABLE, "key was not created in StrongBox")
    }
  }

  /** Map BiometricManager.canAuthenticate(BIOMETRIC_STRONG) to an error, or null when usable. */
  fun mapCanAuthenticate(result: Int): SignerException? = when (result) {
    BiometricManager.BIOMETRIC_SUCCESS -> null
    BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED ->
      SignerException(SignerErrorCode.BIOMETRICS_NOT_ENROLLED, "no strong biometrics are enrolled", "canAuthenticate=$result")
    BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE,
    BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE,
    BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED,
    BiometricManager.BIOMETRIC_ERROR_UNSUPPORTED ->
      SignerException(SignerErrorCode.BIOMETRICS_UNAVAILABLE, "strong biometric authentication is not available", "canAuthenticate=$result")
    else -> SignerException(SignerErrorCode.BIOMETRICS_UNAVAILABLE, "biometric status unknown", "canAuthenticate=$result")
  }

  /** Map a terminal BiometricPrompt error. Non-terminal failures (onAuthenticationFailed) are not errors. */
  fun mapPromptError(errorCode: Int): SignerException {
    val p = "BiometricPrompt.$errorCode"
    return when (errorCode) {
      BiometricPrompt.ERROR_USER_CANCELED,
      BiometricPrompt.ERROR_NEGATIVE_BUTTON,
      BiometricPrompt.ERROR_CANCELED,
      BiometricPrompt.ERROR_TIMEOUT ->
        SignerException(SignerErrorCode.AUTHENTICATION_CANCELLED, "authentication was cancelled", p)
      BiometricPrompt.ERROR_LOCKOUT ->
        SignerException(SignerErrorCode.AUTHENTICATION_LOCKED_OUT, "too many attempts; try again later", p)
      BiometricPrompt.ERROR_LOCKOUT_PERMANENT ->
        SignerException(SignerErrorCode.AUTHENTICATION_LOCKED_OUT, "biometrics locked; unlock the device with its PIN, pattern or password", p)
      BiometricPrompt.ERROR_NO_BIOMETRICS ->
        SignerException(SignerErrorCode.BIOMETRICS_NOT_ENROLLED, "no biometrics are enrolled", p)
      BiometricPrompt.ERROR_HW_NOT_PRESENT,
      BiometricPrompt.ERROR_HW_UNAVAILABLE,
      BiometricPrompt.ERROR_SECURITY_UPDATE_REQUIRED ->
        SignerException(SignerErrorCode.BIOMETRICS_UNAVAILABLE, "biometric hardware is unavailable", p)
      BiometricPrompt.ERROR_NO_DEVICE_CREDENTIAL ->
        SignerException(SignerErrorCode.PASSCODE_NOT_SET, "device has no screen lock", p)
      BiometricPrompt.ERROR_UNABLE_TO_PROCESS,
      BiometricPrompt.ERROR_VENDOR ->
        SignerException(SignerErrorCode.AUTHENTICATION_FAILED, "biometric authentication failed", p)
      else -> SignerException(SignerErrorCode.UNKNOWN, "authentication error", p)
    }
  }
}
