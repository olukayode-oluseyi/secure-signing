export const SIGNING_ALGORITHM = 'ECDSA-P256-SHA256' as const;
export const PUBLIC_KEY_ENCODING = 'spki-der-base64' as const;
export const SIGNATURE_ENCODING = 'ecdsa-der-base64' as const;

/** Maximum payload size in bytes. Approval payloads are small; anything larger is a bug. */
export const MAX_PAYLOAD_BYTES = 16 * 1024;
export const MAX_PROMPT_LENGTH = 256;
export const KEY_ID_PATTERN = /^[A-Za-z0-9._-]{1,64}$/;

export type SigningAlgorithm = typeof SIGNING_ALGORITHM;
export type PublicKeyEncoding = typeof PUBLIC_KEY_ENCODING;
export type SignatureEncoding = typeof SIGNATURE_ENCODING;

/**
 * Which biometric enrollment state the key is bound to.
 * - `biometry-current-set`: key is permanently invalidated if biometrics are added or removed (recommended).
 * - `biometry-any`: key survives enrollment changes; any enrolled biometric can authorize.
 * There is deliberately no policy without authentication.
 */
export type AuthPolicy = 'biometry-current-set' | 'biometry-any';

/**
 * Hardware requirement. iOS always uses the Secure Enclave (StrongBox options map to it).
 * - `strongbox-required`: Android fails with STRONGBOX_UNAVAILABLE if no StrongBox.
 * - `strongbox-preferred`: Android tries StrongBox, then TEE. Reported in `securityLevel`.
 * - `secure-hardware`: Android TEE or better, StrongBox not requested.
 */
export type HardwarePreference = 'strongbox-required' | 'strongbox-preferred' | 'secure-hardware';

export type SecurityLevel = 'secure-enclave' | 'strongbox' | 'tee' | 'software' | 'unknown';

export type CreateKeyOptions = {
  keyId: string;
  authPolicy?: AuthPolicy;
  hardware?: HardwarePreference;
  /** Server-issued, single-use challenge embedded in the Android key attestation certificate. */
  attestationChallenge?: string | Uint8Array;
  /**
   * Allow a key that is NOT protected by secure hardware (emulators/simulators).
   * The key still requires biometric authentication, and is reported as
   * `hardwareBacked: false`, `securityLevel: "software"`. Never enable in production builds.
   */
  allowNonHardwareKey?: boolean;
};

export type KeyAttestation = {
  format: 'android-key';
  /** DER X.509 certificates, base64, leaf first. */
  certificateChain: string[];
};

export type KeyInfo = {
  keyId: string;
  publicKey: string;
  algorithm: SigningAlgorithm;
  publicKeyEncoding: PublicKeyEncoding;
  signatureEncoding: SignatureEncoding;
  authPolicy: AuthPolicy;
  hardwareBacked: boolean | 'unknown';
  securityLevel: SecurityLevel;
  /** Present only in the result of `createKey` on Android when a challenge was supplied. */
  attestation: KeyAttestation | null;
};

export type SignOptions = {
  keyId: string;
  /** Exact bytes to sign. Strings are encoded as UTF-8 without normalization. */
  payload: string | Uint8Array;
  /** Shown in the biometric prompt (iOS reason / Android subtitle). Required. */
  promptMessage: string;
  /** Android prompt title. Defaults to promptMessage. */
  promptTitle?: string;
  /** Android negative button label. Defaults to "Cancel". */
  cancelLabel?: string;
};

export type SignatureResult = {
  keyId: string;
  signature: string;
  algorithm: SigningAlgorithm;
  signatureEncoding: SignatureEncoding;
};

export type Capabilities = {
  platform: 'ios' | 'android' | 'web' | 'unknown';
  secureEnclaveAvailable: boolean;
  strongBoxAvailable: boolean;
  biometricAuthenticationAvailable: boolean;
  biometricAuthenticationEnrolled: boolean;
  deviceSecure: boolean;
};

/** Shape exchanged with the native module. Binary values cross the bridge as base64. */
export type NativeKeyInfo = {
  keyId: string;
  publicKey: string;
  authPolicy: string;
  hardwareBacked: boolean | 'unknown';
  securityLevel: string;
  attestationChain?: string[] | null;
};

export interface NativeSecureSigner {
  isAvailable(): Promise<boolean>;
  getCapabilities(): Promise<Omit<Capabilities, 'platform'> & { platform: string }>;
  createKey(options: {
    keyId: string;
    authPolicy: AuthPolicy;
    hardware: HardwarePreference;
    attestationChallenge: string | null;
    allowNonHardwareKey: boolean;
  }): Promise<NativeKeyInfo>;
  getKeyInfo(keyId: string): Promise<NativeKeyInfo | null>;
  hasKey(keyId: string): Promise<boolean>;
  sign(options: {
    keyId: string;
    payload: string;
    promptMessage: string;
    promptTitle: string;
    cancelLabel: string;
  }): Promise<{ signature: string }>;
  deleteKey(keyId: string): Promise<void>;
}
