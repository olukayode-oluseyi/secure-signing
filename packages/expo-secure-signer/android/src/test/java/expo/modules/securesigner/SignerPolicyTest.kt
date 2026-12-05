package expo.modules.securesigner

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** JVM tests for the pure security decisions. Keystore behaviour is covered in androidTest. */
class SignerPolicyTest {
  @Test fun keyIdValidation() {
    assertTrue(SignerPolicy.isValidKeyId("device-1.payout_key"))
    for (bad in listOf("", "a".repeat(65), "bad/id", "with space", "ключ")) {
      assertEquals(false, SignerPolicy.isValidKeyId(bad))
    }
    assertEquals("expo-secure-signer.k1", SignerPolicy.alias("k1"))
  }

  @Test fun strongBoxRequiredFailsWithoutStrongBox() {
    val e = assertThrows(SignerException::class.java) {
      SignerPolicy.strongBoxPlan(HardwarePreference.STRONGBOX_REQUIRED, 33, hasStrongBoxFeature = false)
    }
    assertEquals(SignerErrorCode.STRONGBOX_UNAVAILABLE, e.code)
    assertThrows(SignerException::class.java) {
      SignerPolicy.strongBoxPlan(HardwarePreference.STRONGBOX_REQUIRED, 27, hasStrongBoxFeature = true)
    }
  }

  @Test fun strongBoxPlans() {
    assertEquals(StrongBoxPlan.STRONGBOX_ONLY, SignerPolicy.strongBoxPlan(HardwarePreference.STRONGBOX_REQUIRED, 28, true))
    assertEquals(StrongBoxPlan.STRONGBOX_THEN_TEE, SignerPolicy.strongBoxPlan(HardwarePreference.STRONGBOX_PREFERRED, 34, true))
    assertEquals(StrongBoxPlan.TEE_ONLY, SignerPolicy.strongBoxPlan(HardwarePreference.STRONGBOX_PREFERRED, 34, false))
    assertEquals(StrongBoxPlan.TEE_ONLY, SignerPolicy.strongBoxPlan(HardwarePreference.STRONGBOX_PREFERRED, 26, true))
    assertEquals(StrongBoxPlan.TEE_ONLY, SignerPolicy.strongBoxPlan(HardwarePreference.SECURE_HARDWARE, 34, true))
  }

  @Test fun classifyApi31() {
    assertEquals(SecurityLevelName.STRONGBOX, SignerPolicy.classify(SignerPolicy.LEVEL_STRONGBOX, true, false))
    assertEquals(SecurityLevelName.TEE, SignerPolicy.classify(SignerPolicy.LEVEL_TRUSTED_ENVIRONMENT, true, true))
    assertEquals(SecurityLevelName.SOFTWARE, SignerPolicy.classify(SignerPolicy.LEVEL_SOFTWARE, false, false))
    assertEquals(SecurityLevelName.UNKNOWN, SignerPolicy.classify(SignerPolicy.LEVEL_UNKNOWN_SECURE, true, false))
    assertEquals(true, SignerPolicy.hardwareBacked(SignerPolicy.LEVEL_UNKNOWN_SECURE, true))
    assertNull(SignerPolicy.hardwareBacked(SignerPolicy.LEVEL_UNKNOWN, false))
  }

  @Test fun classifyLegacyNeverClaimsMoreThanKnown() {
    assertEquals(SecurityLevelName.SOFTWARE, SignerPolicy.classify(null, false, true))
    assertEquals(SecurityLevelName.UNKNOWN, SignerPolicy.classify(null, true, false))
    assertEquals(SecurityLevelName.STRONGBOX, SignerPolicy.classify(null, true, true))
  }

  @Test fun softwareKeysRejectedUnlessOptedIn() {
    val e = assertThrows(SignerException::class.java) {
      SignerPolicy.enforceGeneratedKey(SecurityLevelName.SOFTWARE, false, HardwarePreference.STRONGBOX_PREFERRED, false)
    }
    assertEquals(SignerErrorCode.SECURE_HARDWARE_UNAVAILABLE, e.code)
    // Unknown hardware backing is not "hardware" either.
    assertThrows(SignerException::class.java) {
      SignerPolicy.enforceGeneratedKey(SecurityLevelName.UNKNOWN, null, HardwarePreference.SECURE_HARDWARE, false)
    }
    SignerPolicy.enforceGeneratedKey(SecurityLevelName.SOFTWARE, false, HardwarePreference.SECURE_HARDWARE, true)
    SignerPolicy.enforceGeneratedKey(SecurityLevelName.TEE, true, HardwarePreference.STRONGBOX_PREFERRED, false)
  }

  @Test fun strongBoxRequiredRejectsTeeKey() {
    val e = assertThrows(SignerException::class.java) {
      SignerPolicy.enforceGeneratedKey(SecurityLevelName.TEE, true, HardwarePreference.STRONGBOX_REQUIRED, false)
    }
    assertEquals(SignerErrorCode.STRONGBOX_UNAVAILABLE, e.code)
  }

  @Test fun promptErrorMapping() {
    fun code(c: Int) = SignerPolicy.mapPromptError(c).code
    assertEquals(SignerErrorCode.AUTHENTICATION_CANCELLED, code(BiometricPrompt.ERROR_USER_CANCELED))
    assertEquals(SignerErrorCode.AUTHENTICATION_CANCELLED, code(BiometricPrompt.ERROR_NEGATIVE_BUTTON))
    assertEquals(SignerErrorCode.AUTHENTICATION_CANCELLED, code(BiometricPrompt.ERROR_CANCELED))
    assertEquals(SignerErrorCode.AUTHENTICATION_LOCKED_OUT, code(BiometricPrompt.ERROR_LOCKOUT))
    assertEquals(SignerErrorCode.AUTHENTICATION_LOCKED_OUT, code(BiometricPrompt.ERROR_LOCKOUT_PERMANENT))
    assertEquals(SignerErrorCode.BIOMETRICS_NOT_ENROLLED, code(BiometricPrompt.ERROR_NO_BIOMETRICS))
    assertEquals(SignerErrorCode.BIOMETRICS_UNAVAILABLE, code(BiometricPrompt.ERROR_HW_NOT_PRESENT))
    assertEquals(SignerErrorCode.AUTHENTICATION_FAILED, code(BiometricPrompt.ERROR_UNABLE_TO_PROCESS))
    assertEquals(SignerErrorCode.UNKNOWN, code(9999))
    assertEquals("authentication was cancelled [platform:BiometricPrompt.10]",
      SignerPolicy.mapPromptError(BiometricPrompt.ERROR_USER_CANCELED).jsMessage)
  }

  @Test fun canAuthenticateMapping() {
    assertNull(SignerPolicy.mapCanAuthenticate(BiometricManager.BIOMETRIC_SUCCESS))
    assertEquals(SignerErrorCode.BIOMETRICS_NOT_ENROLLED,
      SignerPolicy.mapCanAuthenticate(BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED)?.code)
    assertEquals(SignerErrorCode.BIOMETRICS_UNAVAILABLE,
      SignerPolicy.mapCanAuthenticate(BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE)?.code)
  }
}
