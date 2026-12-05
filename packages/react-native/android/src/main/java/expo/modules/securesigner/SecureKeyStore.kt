package expo.modules.securesigner

import android.app.KeyguardManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.Signature
import java.security.spec.ECGenParameterSpec

data class KeyDescription(
  val keyId: String,
  val publicKeySpki: ByteArray,
  val authPolicy: AuthPolicy,
  val hardwareBacked: Boolean?,
  val securityLevel: SecurityLevelName,
  val attestationChain: List<ByteArray>?,
) {
  fun toMap(): Map<String, Any?> = mapOf(
    "keyId" to keyId,
    "publicKey" to Base64.encodeToString(publicKeySpki, Base64.NO_WRAP),
    "authPolicy" to authPolicy.value,
    "hardwareBacked" to (hardwareBacked ?: "unknown"),
    "securityLevel" to securityLevel.value,
    "attestationChain" to attestationChain?.map { Base64.encodeToString(it, Base64.NO_WRAP) },
  )
}

/**
 * Android Keystore operations, independent of Expo and of any UI so they can be
 * exercised by instrumented tests. Private keys never leave the Keystore: only
 * handles (PrivateKey / Signature) are used, and they are never serialized.
 */
class SecureKeyStore(private val context: Context) {
  private val keyStore: KeyStore by lazy { KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) } }

  val hasStrongBox: Boolean
    get() = Build.VERSION.SDK_INT >= 28 &&
      context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

  val isDeviceSecure: Boolean
    get() = (context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager).isDeviceSecure

  fun biometricStatus(): Int =
    BiometricManager.from(context).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)

  fun requireBiometricsReady() {
    if (!isDeviceSecure) throw SignerException(SignerErrorCode.PASSCODE_NOT_SET, "device has no screen lock")
    SignerPolicy.mapCanAuthenticate(biometricStatus())?.let { throw it }
  }

  fun hasKey(keyId: String): Boolean {
    SignerPolicy.requireValidKeyId(keyId)
    return keyStore.containsAlias(SignerPolicy.alias(keyId))
  }

  fun deleteKey(keyId: String) {
    SignerPolicy.requireValidKeyId(keyId)
    val alias = SignerPolicy.alias(keyId)
    if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
  }

  fun createKey(
    keyId: String,
    policy: AuthPolicy,
    pref: HardwarePreference,
    attestationChallenge: ByteArray?,
    allowNonHardwareKey: Boolean,
  ): KeyDescription {
    SignerPolicy.requireValidKeyId(keyId)
    val alias = SignerPolicy.alias(keyId)
    if (keyStore.containsAlias(alias)) {
      throw SignerException(SignerErrorCode.KEY_ALREADY_EXISTS, "a key already exists for this keyId")
    }
    requireBiometricsReady()

    val plan = SignerPolicy.strongBoxPlan(pref, Build.VERSION.SDK_INT, hasStrongBox)
    var usedStrongBox = plan != StrongBoxPlan.TEE_ONLY
    try {
      generate(alias, policy, usedStrongBox, attestationChallenge)
    } catch (e: ProviderException) {
      val strongBoxMissing = Build.VERSION.SDK_INT >= 28 &&
        e is android.security.keystore.StrongBoxUnavailableException
      when {
        strongBoxMissing && plan == StrongBoxPlan.STRONGBOX_THEN_TEE -> {
          usedStrongBox = false
          generate(alias, policy, false, attestationChallenge)
        }
        strongBoxMissing -> throw SignerException(
          SignerErrorCode.STRONGBOX_UNAVAILABLE, "StrongBox is not available on this device", "StrongBoxUnavailableException", e,
        )
        else -> throw SignerException(SignerErrorCode.UNKNOWN, "key generation failed", e.javaClass.simpleName, e)
      }
    } catch (e: SignerException) {
      throw e
    } catch (e: Exception) {
      throw SignerException(SignerErrorCode.UNKNOWN, "key generation failed", e.javaClass.simpleName, e)
    }

    try {
      val description = describe(keyId, usedStrongBox, includeAttestation = attestationChallenge != null)
        ?: throw SignerException(SignerErrorCode.UNKNOWN, "generated key not found")
      SignerPolicy.enforceGeneratedKey(description.securityLevel, description.hardwareBacked, pref, allowNonHardwareKey)
      return description
    } catch (e: Exception) {
      // Never leave behind a key that failed our requirements.
      runCatching { keyStore.deleteEntry(alias) }
      throw e
    }
  }

  private fun generate(alias: String, policy: AuthPolicy, strongBox: Boolean, challenge: ByteArray?) {
    val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
      .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
      .setDigests(KeyProperties.DIGEST_SHA256)
      .setUserAuthenticationRequired(true)
      .setInvalidatedByBiometricEnrollment(policy == AuthPolicy.BIOMETRY_CURRENT_SET)
    if (Build.VERSION.SDK_INT >= 30) {
      // 0 seconds = authentication required for every use, strong biometrics only.
      builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
    } else {
      // -1 = every use must be authorized through BiometricPrompt + CryptoObject (biometric only).
      @Suppress("DEPRECATION")
      builder.setUserAuthenticationValidityDurationSeconds(-1)
    }
    if (Build.VERSION.SDK_INT >= 28) {
      builder.setUnlockedDeviceRequired(true)
      if (strongBox) builder.setIsStrongBoxBacked(true)
    }
    if (challenge != null) builder.setAttestationChallenge(challenge)

    val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
    kpg.initialize(builder.build())
    kpg.generateKeyPair()
  }

  /** Returns null if no key exists. [createdWithStrongBox] only matters below API 31. */
  fun describe(keyId: String, createdWithStrongBox: Boolean = false, includeAttestation: Boolean = false): KeyDescription? {
    SignerPolicy.requireValidKeyId(keyId)
    val alias = SignerPolicy.alias(keyId)
    val privateKey = keyStore.getKey(alias, null) as? PrivateKey ?: return null
    val cert = keyStore.getCertificate(alias)
      ?: throw SignerException(SignerErrorCode.UNKNOWN, "public key certificate missing")
    val info = KeyFactory.getInstance(privateKey.algorithm, ANDROID_KEYSTORE)
      .getKeySpec(privateKey, KeyInfo::class.java)

    if (!info.isUserAuthenticationRequired) {
      // Defense in depth: refuse to use any key under our prefix that does not require auth.
      throw SignerException(SignerErrorCode.KEY_INVALIDATED, "key does not require user authentication; delete and re-enroll")
    }

    val level: Int? = if (Build.VERSION.SDK_INT >= 31) info.securityLevel else null
    @Suppress("DEPRECATION")
    val inside = info.isInsideSecureHardware
    val chain = if (includeAttestation) keyStore.getCertificateChain(alias)?.map { it.encoded } else null

    return KeyDescription(
      keyId = keyId,
      publicKeySpki = cert.publicKey.encoded, // X.509 SubjectPublicKeyInfo DER
      authPolicy = if (info.isInvalidatedByBiometricEnrollment) AuthPolicy.BIOMETRY_CURRENT_SET else AuthPolicy.BIOMETRY_ANY,
      hardwareBacked = SignerPolicy.hardwareBacked(level, inside),
      securityLevel = SignerPolicy.classify(level, inside, createdWithStrongBox),
      attestationChain = chain,
    )
  }

  /**
   * Returns a Signature initialized for signing. It cannot produce a signature
   * until the user authenticates through BiometricPrompt with this object.
   */
  fun initSignature(keyId: String): Signature {
    SignerPolicy.requireValidKeyId(keyId)
    val privateKey = keyStore.getKey(SignerPolicy.alias(keyId), null) as? PrivateKey
      ?: throw SignerException(SignerErrorCode.KEY_NOT_FOUND, "no key exists for this keyId")
    try {
      return Signature.getInstance(SIGNATURE_ALGORITHM).apply { initSign(privateKey) }
    } catch (e: KeyPermanentlyInvalidatedException) {
      throw SignerException(
        SignerErrorCode.KEY_INVALIDATED, "biometric enrollment changed; the key is no longer usable", "KeyPermanentlyInvalidatedException", e,
      )
    } catch (e: Exception) {
      if (Build.VERSION.SDK_INT >= 28 && e.javaClass.simpleName == "UnlockedDeviceRequiredException") {
        throw SignerException(SignerErrorCode.DEVICE_LOCKED, "device is locked", e.javaClass.simpleName, e)
      }
      throw SignerException(SignerErrorCode.SIGNING_FAILED, "could not initialize signing", e.javaClass.simpleName, e)
    }
  }

  companion object {
    const val ANDROID_KEYSTORE = "AndroidKeyStore"
    const val SIGNATURE_ALGORITHM = "SHA256withECDSA" // DER-encoded output
  }
}
