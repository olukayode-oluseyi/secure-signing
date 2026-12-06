package expo.modules.securesigner

import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import expo.modules.kotlin.Promise
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import expo.modules.kotlin.records.Field
import expo.modules.kotlin.records.Record
import java.security.SignatureException
import java.util.concurrent.atomic.AtomicBoolean

class CreateKeyArgs : Record {
  @Field val keyId: String = ""
  @Field val authPolicy: String = "biometry-current-set"
  @Field val hardware: String = "strongbox-preferred"
  @Field val attestationChallenge: String? = null
  @Field val allowNonHardwareKey: Boolean = false
}

class SignArgs : Record {
  @Field val keyId: String = ""
  @Field val payload: String = ""
  @Field val promptMessage: String = ""
  @Field val promptTitle: String = ""
  @Field val cancelLabel: String = "Cancel"
}

class SecureSignerModule : Module() {
  private val signInFlight = AtomicBoolean(false)

  private val store: SecureKeyStore
    get() = SecureKeyStore(
      appContext.reactContext
        ?: throw SignerException(SignerErrorCode.NOT_AVAILABLE, "React context is not available"),
    )

  override fun definition() = ModuleDefinition {
    Name("SecureSigner")

    AsyncFunction("isAvailable") {
      val s = store
      val status = s.biometricStatus()
      // Hardware present (enrolled or not). Keystore itself is always present on API 24+.
      status == BiometricManager.BIOMETRIC_SUCCESS || status == BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED
    }

    AsyncFunction("getCapabilities") {
      val s = store
      val status = s.biometricStatus()
      mapOf(
        "platform" to "android",
        "secureEnclaveAvailable" to false,
        "strongBoxAvailable" to s.hasStrongBox,
        "biometricAuthenticationAvailable" to
          (status == BiometricManager.BIOMETRIC_SUCCESS || status == BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED),
        "biometricAuthenticationEnrolled" to (status == BiometricManager.BIOMETRIC_SUCCESS),
        "deviceSecure" to s.isDeviceSecure,
      )
    }

    AsyncFunction("createKey") { args: CreateKeyArgs, promise: Promise ->
      run(promise) {
        val challenge = args.attestationChallenge?.let { decodeBase64(it, "attestationChallenge") }
        if (challenge != null && (challenge.isEmpty() || challenge.size > SignerPolicy.MAX_CHALLENGE_BYTES)) {
          throw SignerException(SignerErrorCode.INVALID_ARGUMENT, "attestationChallenge has invalid length")
        }
        store.createKey(
          args.keyId,
          AuthPolicy.from(args.authPolicy),
          HardwarePreference.from(args.hardware),
          challenge,
          args.allowNonHardwareKey,
        ).toMap()
      }
    }

    AsyncFunction("getKeyInfo") { keyId: String, promise: Promise ->
      run(promise) { store.describe(keyId)?.toMap() }
    }

    AsyncFunction("hasKey") { keyId: String, promise: Promise ->
      run(promise) { store.hasKey(keyId) }
    }

    AsyncFunction("deleteKey") { keyId: String, promise: Promise ->
      run(promise) {
        store.deleteKey(keyId)
        null
      }
    }

    AsyncFunction("sign") { args: SignArgs, promise: Promise ->
      sign(args, promise)
    }
  }

  private fun run(promise: Promise, body: () -> Any?) {
    try {
      promise.resolve(body())
    } catch (e: SignerException) {
      promise.reject(e.code.value, e.jsMessage, null)
    } catch (e: Exception) {
      // Do not forward raw platform messages; they are not part of the contract.
      promise.reject(SignerErrorCode.UNKNOWN.value, "unexpected error [platform:${e.javaClass.simpleName}]", null)
    }
  }

  private fun decodeBase64(value: String, name: String): ByteArray {
    val bytes = try {
      Base64.decode(value, Base64.NO_WRAP)
    } catch (e: IllegalArgumentException) {
      throw SignerException(SignerErrorCode.INVALID_ARGUMENT, "$name is not valid base64")
    }
    // Reject non-canonical encodings so the signed bytes are unambiguous.
    if (Base64.encodeToString(bytes, Base64.NO_WRAP) != value) {
      throw SignerException(SignerErrorCode.INVALID_ARGUMENT, "$name is not canonical base64")
    }
    return bytes
  }

  private fun sign(args: SignArgs, promise: Promise) {
    val payload: ByteArray
    val keyStore: SecureKeyStore
    try {
      SignerPolicy.requireValidKeyId(args.keyId)
      if (args.promptMessage.isBlank()) throw SignerException(SignerErrorCode.INVALID_ARGUMENT, "promptMessage is required")
      payload = decodeBase64(args.payload, "payload")
      if (payload.isEmpty()) throw SignerException(SignerErrorCode.INVALID_ARGUMENT, "payload must be non-empty")
      if (payload.size > SignerPolicy.MAX_PAYLOAD_BYTES) throw SignerException(SignerErrorCode.PAYLOAD_TOO_LARGE, "payload is too large")
      keyStore = store
    } catch (e: SignerException) {
      promise.reject(e.code.value, e.jsMessage, null)
      return
    }

    if (!signInFlight.compareAndSet(false, true)) {
      promise.reject(SignerErrorCode.AUTHENTICATION_IN_PROGRESS.value, "another signing operation is in progress", null)
      return
    }
    val done = AtomicBoolean(false)
    val finish: (Result<String>) -> Unit = finish@{ result ->
      if (!done.compareAndSet(false, true)) return@finish
      signInFlight.set(false)
      result.fold(
        onSuccess = { promise.resolve(mapOf("signature" to it)) },
        onFailure = { e ->
          val se = e as? SignerException
            ?: SignerException(SignerErrorCode.UNKNOWN, "unexpected error", e.javaClass.simpleName)
          promise.reject(se.code.value, se.jsMessage, null)
        },
      )
    }

    try {
      val activity = appContext.currentActivity as? FragmentActivity
        ?: throw SignerException(SignerErrorCode.ACTIVITY_UNAVAILABLE, "no foreground FragmentActivity to host the biometric prompt")
      // Key existence and invalidation are checked before prompting, so the user is never asked to authenticate for a dead key.
      val signature = keyStore.initSignature(args.keyId)
      keyStore.requireBiometricsReady()

      val callback = object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
          val authorized = result.cryptoObject?.signature
          if (authorized == null) {
            finish(Result.failure(SignerException(SignerErrorCode.SIGNING_FAILED, "authentication was not bound to the signing operation")))
            return
          }
          try {
            authorized.update(payload)
            val der = authorized.sign()
            finish(Result.success(Base64.encodeToString(der, Base64.NO_WRAP)))
          } catch (e: SignatureException) {
            finish(Result.failure(SignerException(SignerErrorCode.SIGNING_FAILED, "signing failed", e.javaClass.simpleName, e)))
          } catch (e: Exception) {
            finish(Result.failure(SignerException(SignerErrorCode.SIGNING_FAILED, "signing failed", e.javaClass.simpleName, e)))
          }
        }

        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
          finish(Result.failure(SignerPolicy.mapPromptError(errorCode)))
        }

        // A single non-matching attempt is not terminal; the prompt stays open until success, cancel or lockout.
        override fun onAuthenticationFailed() = Unit
      }

      val title = args.promptTitle.ifBlank { args.promptMessage }
      val infoBuilder = BiometricPrompt.PromptInfo.Builder()
        .setTitle(title)
        .setNegativeButtonText(args.cancelLabel.ifBlank { "Cancel" })
        .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        .setConfirmationRequired(true)
      if (title != args.promptMessage) infoBuilder.setDescription(args.promptMessage)
      val info = infoBuilder.build()

      activity.runOnUiThread {
        try {
          BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), callback)
            .authenticate(info, BiometricPrompt.CryptoObject(signature))
        } catch (e: Exception) {
          finish(Result.failure(SignerException(SignerErrorCode.UNKNOWN, "could not show biometric prompt", e.javaClass.simpleName, e)))
        }
      }
    } catch (e: Exception) {
      finish(Result.failure(e))
    }
  }
}
