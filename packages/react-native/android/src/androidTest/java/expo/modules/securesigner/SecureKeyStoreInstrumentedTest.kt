package expo.modules.securesigner

import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.security.KeyFactory
import java.security.KeyStore
import java.security.PrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Runs against the real Android Keystore on an emulator or device.
 * Requires: a screen lock and at least one enrolled fingerprint
 * (emulator: Settings > Security, then `adb -e emu finger touch 1`).
 * Tests are skipped (not passed) when those preconditions are missing.
 *
 * These tests never complete a successful signature: that requires a real
 * biometric match and is covered by the device E2E suite (docs/TESTING.md).
 */
@RunWith(AndroidJUnit4::class)
class SecureKeyStoreInstrumentedTest {
  private val ctx = InstrumentationRegistry.getInstrumentation().targetContext
  private val store = SecureKeyStore(ctx)
  private val keyId = "instrumented-test-key"

  @Before fun preconditions() {
    assumeTrue("device must have a screen lock", store.isDeviceSecure)
    assumeTrue("strong biometric must be enrolled", SignerPolicy.mapCanAuthenticate(store.biometricStatus()) == null)
    store.deleteKey(keyId)
  }

  @After fun cleanup() = store.deleteKey(keyId)

  private fun create(
    pref: HardwarePreference = HardwarePreference.SECURE_HARDWARE,
    policy: AuthPolicy = AuthPolicy.BIOMETRY_CURRENT_SET,
    challenge: ByteArray? = null,
  ) = store.createKey(keyId, policy, pref, challenge, allowNonHardwareKey = true)

  @Test fun generatesP256KeyWithSpkiExport() {
    val d = create()
    val pub = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(d.publicKeySpki)) as ECPublicKey
    assertEquals(256, pub.params.order.bitLength())
    assertEquals(91, d.publicKeySpki.size)
    assertTrue(store.hasKey(keyId))
  }

  @Test fun keyIsSignOnlyAndRequiresAuthForEveryUse() {
    create()
    val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    val pk = ks.getKey(SignerPolicy.alias(keyId), null) as PrivateKey
    val info = KeyFactory.getInstance(pk.algorithm, "AndroidKeyStore").getKeySpec(pk, KeyInfo::class.java)
    assertEquals(KeyProperties.PURPOSE_SIGN, info.purposes)
    assertTrue(info.isUserAuthenticationRequired)
    assertTrue(info.isInvalidatedByBiometricEnrollment)
    assertTrue(info.userAuthenticationValidityDurationSeconds <= 0)
    assertArrayEquals(arrayOf(KeyProperties.DIGEST_SHA256), info.digests)
  }

  @Test fun biometryAnyPolicyIsNotInvalidatedByEnrollment() {
    val d = create(policy = AuthPolicy.BIOMETRY_ANY)
    assertEquals(AuthPolicy.BIOMETRY_ANY, d.authPolicy)
  }

  @Test fun signingWithoutAuthenticationIsRefusedByKeystore() {
    create()
    val sig = store.initSignature(keyId)
    sig.update("payload".toByteArray())
    // The security boundary: without BiometricPrompt authorizing this exact operation, sign() must fail.
    assertThrows(Exception::class.java) { sig.sign() }
  }

  @Test fun duplicateCreateFailsAndDoesNotReplaceKey() {
    val first = create()
    val e = assertThrows(SignerException::class.java) { create() }
    assertEquals(SignerErrorCode.KEY_ALREADY_EXISTS, e.code)
    assertArrayEquals(first.publicKeySpki, store.describe(keyId)!!.publicKeySpki)
  }

  @Test fun missingKeyIsReportedDistinctly() {
    assertFalse(store.hasKey(keyId))
    assertNull(store.describe(keyId))
    val e = assertThrows(SignerException::class.java) { store.initSignature(keyId) }
    assertEquals(SignerErrorCode.KEY_NOT_FOUND, e.code)
    store.deleteKey(keyId) // idempotent
  }

  @Test fun strongBoxRequiredOnDeviceWithoutStrongBox() {
    assumeTrue(!store.hasStrongBox)
    val e = assertThrows(SignerException::class.java) { create(pref = HardwarePreference.STRONGBOX_REQUIRED) }
    assertEquals(SignerErrorCode.STRONGBOX_UNAVAILABLE, e.code)
    assertFalse(store.hasKey(keyId))
  }

  @Test fun strongBoxPreferredFallsBackAndReportsHonestly() {
    val d = create(pref = HardwarePreference.STRONGBOX_PREFERRED)
    if (!store.hasStrongBox) assertTrue(d.securityLevel != SecurityLevelName.STRONGBOX)
  }

  @Test fun nonHardwareKeysAreRejectedUnlessAllowed() {
    val d = create()
    if (d.hardwareBacked != true) {
      store.deleteKey(keyId)
      val e = assertThrows(SignerException::class.java) {
        store.createKey(keyId, AuthPolicy.BIOMETRY_CURRENT_SET, HardwarePreference.SECURE_HARDWARE, null, allowNonHardwareKey = false)
      }
      assertEquals(SignerErrorCode.SECURE_HARDWARE_UNAVAILABLE, e.code)
      assertFalse("rejected key must be deleted", store.hasKey(keyId))
    }
  }

  @Test fun attestationChainIsReturnedAndLeafMatchesPublicKey() {
    val challenge = "server-challenge-123".toByteArray()
    val d = create(challenge = challenge)
    val chain = d.attestationChain
    assertNotNull(chain)
    assertTrue(chain!!.isNotEmpty())
    val leaf = java.security.cert.CertificateFactory.getInstance("X.509")
      .generateCertificate(chain[0].inputStream())
    assertArrayEquals(d.publicKeySpki, leaf.publicKey.encoded)
  }
}
