import { base64Encode, isCanonicalBase64, payloadToBytes, utf8Encode } from './encoding';
import { SecureSignerError, toSecureSignerError } from './errors';
import {
  AuthPolicy,
  Capabilities,
  CreateKeyOptions,
  HardwarePreference,
  KEY_ID_PATTERN,
  KeyInfo,
  MAX_PAYLOAD_BYTES,
  MAX_PROMPT_LENGTH,
  NativeKeyInfo,
  NativeSecureSigner,
  PUBLIC_KEY_ENCODING,
  SecurityLevel,
  SIGNATURE_ENCODING,
  SIGNING_ALGORITHM,
  SignatureResult,
  SignOptions,
} from './types';

const AUTH_POLICIES: readonly AuthPolicy[] = ['biometry-current-set', 'biometry-any'];
const HARDWARE: readonly HardwarePreference[] = ['strongbox-required', 'strongbox-preferred', 'secure-hardware'];
const SECURITY_LEVELS: readonly SecurityLevel[] = ['secure-enclave', 'strongbox', 'tee', 'software', 'unknown'];
const MAX_CHALLENGE_BYTES = 128;

export type Platform = Capabilities['platform'];

export interface SecureSigner {
  isAvailable(): Promise<boolean>;
  getCapabilities(): Promise<Capabilities>;
  createKey(options: CreateKeyOptions): Promise<KeyInfo>;
  getKeyInfo(keyId: string): Promise<KeyInfo | null>;
  hasKey(keyId: string): Promise<boolean>;
  sign(options: SignOptions): Promise<SignatureResult>;
  deleteKey(keyId: string): Promise<void>;
}

function invalid(message: string): never {
  throw new SecureSignerError('INVALID_ARGUMENT', message);
}

export function assertKeyId(keyId: unknown): asserts keyId is string {
  if (typeof keyId !== 'string' || !KEY_ID_PATTERN.test(keyId)) {
    invalid('keyId must match /^[A-Za-z0-9._-]{1,64}$/');
  }
}

function assertPrompt(name: string, value: unknown, required: boolean): string | undefined {
  if (value === undefined && !required) return undefined;
  if (typeof value !== 'string' || value.trim().length === 0 || value.length > MAX_PROMPT_LENGTH) {
    invalid(`${name} must be a non-empty string of at most ${MAX_PROMPT_LENGTH} characters`);
  }
  return value;
}

function assertPlainObject(o: unknown, name: string): asserts o is Record<string, unknown> {
  if (typeof o !== 'object' || o === null || Array.isArray(o)) invalid(`${name} must be an object`);
}

/**
 * Copy only the documented fields from native output. This guarantees the
 * public result can never carry anything else (e.g. key material) even if a
 * native bug added extra properties.
 */
function toKeyInfo(n: NativeKeyInfo | null | undefined, expectedKeyId: string): KeyInfo {
  if (!n || n.keyId !== expectedKeyId || !isCanonicalBase64(n.publicKey)) {
    throw new SecureSignerError('UNKNOWN', 'native module returned malformed key info');
  }
  const authPolicy = (AUTH_POLICIES as readonly string[]).includes(n.authPolicy)
    ? (n.authPolicy as AuthPolicy)
    : null;
  if (!authPolicy) throw new SecureSignerError('UNKNOWN', 'native module returned unknown authPolicy');
  const securityLevel = (SECURITY_LEVELS as readonly string[]).includes(n.securityLevel)
    ? (n.securityLevel as SecurityLevel)
    : 'unknown';
  const hardwareBacked = n.hardwareBacked === true || n.hardwareBacked === false ? n.hardwareBacked : 'unknown';
  const chain = Array.isArray(n.attestationChain) ? n.attestationChain : null;
  if (chain && !chain.every(isCanonicalBase64)) {
    throw new SecureSignerError('UNKNOWN', 'native module returned malformed attestation chain');
  }
  return {
    keyId: n.keyId,
    publicKey: n.publicKey,
    algorithm: SIGNING_ALGORITHM,
    publicKeyEncoding: PUBLIC_KEY_ENCODING,
    signatureEncoding: SIGNATURE_ENCODING,
    authPolicy,
    hardwareBacked,
    securityLevel,
    attestation: chain && chain.length > 0 ? { format: 'android-key', certificateChain: [...chain] } : null,
  };
}

function notAvailable(platform: Platform): SecureSignerError {
  const hint =
    platform === 'web'
      ? '@secure-signing/react-native does not support web'
      : '@secure-signing/react-native native module not found. It does not run in Expo Go; use a development build (npx expo run:ios|run:android or EAS Build)';
  return new SecureSignerError('NOT_AVAILABLE', hint);
}

/**
 * Build the public API around a native implementation. Exposed for testing and
 * for advanced integrations; apps should use the default exports in index.ts.
 */
export function createSecureSigner(native: NativeSecureSigner | null, platform: Platform): SecureSigner {
  let signInFlight = false;

  const requireNative = (): NativeSecureSigner => {
    if (!native) throw notAvailable(platform);
    return native;
  };

  const call = async <T>(fn: (n: NativeSecureSigner) => Promise<T>): Promise<T> => {
    const n = requireNative();
    try {
      return await fn(n);
    } catch (e) {
      throw toSecureSignerError(e);
    }
  };

  return {
    async isAvailable() {
      if (!native) return false;
      try {
        return (await native.isAvailable()) === true;
      } catch {
        return false;
      }
    },

    async getCapabilities() {
      if (!native) {
        return {
          platform,
          secureEnclaveAvailable: false,
          strongBoxAvailable: false,
          biometricAuthenticationAvailable: false,
          biometricAuthenticationEnrolled: false,
          deviceSecure: false,
        };
      }
      const c = await call((n) => n.getCapabilities());
      return {
        platform: c.platform === 'ios' || c.platform === 'android' ? c.platform : 'unknown',
        secureEnclaveAvailable: c.secureEnclaveAvailable === true,
        strongBoxAvailable: c.strongBoxAvailable === true,
        biometricAuthenticationAvailable: c.biometricAuthenticationAvailable === true,
        biometricAuthenticationEnrolled: c.biometricAuthenticationEnrolled === true,
        deviceSecure: c.deviceSecure === true,
      };
    },

    async createKey(options) {
      assertPlainObject(options, 'options');
      assertKeyId(options.keyId);
      const authPolicy = options.authPolicy ?? 'biometry-current-set';
      if (!AUTH_POLICIES.includes(authPolicy)) invalid(`authPolicy must be one of ${AUTH_POLICIES.join(', ')}`);
      const hardware = options.hardware ?? 'strongbox-preferred';
      if (!HARDWARE.includes(hardware)) invalid(`hardware must be one of ${HARDWARE.join(', ')}`);
      if (options.allowNonHardwareKey !== undefined && typeof options.allowNonHardwareKey !== 'boolean') {
        invalid('allowNonHardwareKey must be a boolean');
      }
      let attestationChallenge: string | null = null;
      if (options.attestationChallenge !== undefined) {
        const c = options.attestationChallenge;
        const bytes = typeof c === 'string' ? utf8Encode(c) : c instanceof Uint8Array ? new Uint8Array(c) : null;
        if (!bytes || bytes.length === 0 || bytes.length > MAX_CHALLENGE_BYTES) {
          invalid(`attestationChallenge must be a non-empty string or Uint8Array of at most ${MAX_CHALLENGE_BYTES} bytes`);
        }
        attestationChallenge = base64Encode(bytes);
      }
      const keyId = options.keyId;
      const result = await call((n) =>
        n.createKey({
          keyId,
          authPolicy,
          hardware,
          attestationChallenge,
          allowNonHardwareKey: options.allowNonHardwareKey === true,
        }),
      );
      return toKeyInfo(result, keyId);
    },

    async getKeyInfo(keyId) {
      assertKeyId(keyId);
      const result = await call((n) => n.getKeyInfo(keyId));
      if (result === null || result === undefined) return null;
      const info = toKeyInfo(result, keyId);
      return { ...info, attestation: null };
    },

    async hasKey(keyId) {
      assertKeyId(keyId);
      return (await call((n) => n.hasKey(keyId))) === true;
    },

    async sign(options) {
      assertPlainObject(options, 'options');
      assertKeyId(options.keyId);
      const promptMessage = assertPrompt('promptMessage', options.promptMessage, true)!;
      const promptTitle = assertPrompt('promptTitle', options.promptTitle, false) ?? promptMessage;
      const cancelLabel = assertPrompt('cancelLabel', options.cancelLabel, false) ?? 'Cancel';
      const bytes = payloadToBytes(options.payload);
      if (bytes.length === 0) invalid('payload must not be empty');
      if (bytes.length > MAX_PAYLOAD_BYTES) {
        throw new SecureSignerError('PAYLOAD_TOO_LARGE', `payload exceeds ${MAX_PAYLOAD_BYTES} bytes`);
      }
      const n = requireNative();
      if (signInFlight) {
        throw new SecureSignerError('AUTHENTICATION_IN_PROGRESS', 'another sign() call is awaiting authentication');
      }
      const keyId = options.keyId;
      signInFlight = true;
      try {
        const result = await n.sign({ keyId, payload: base64Encode(bytes), promptMessage, promptTitle, cancelLabel });
        if (!result || !isCanonicalBase64(result.signature)) {
          throw new SecureSignerError('SIGNING_FAILED', 'native module returned a malformed signature');
        }
        return {
          keyId,
          signature: result.signature,
          algorithm: SIGNING_ALGORITHM,
          signatureEncoding: SIGNATURE_ENCODING,
        };
      } catch (e) {
        throw toSecureSignerError(e);
      } finally {
        signInFlight = false;
      }
    },

    async deleteKey(keyId) {
      assertKeyId(keyId);
      await call((n) => n.deleteKey(keyId));
    },
  };
}
