import { Platform, requireOptionalNativeModule } from 'expo-modules-core';

import { createSecureSigner, Platform as SignerPlatform } from './signer';
import type { NativeSecureSigner } from './types';

const platform: SignerPlatform =
  Platform.OS === 'ios' || Platform.OS === 'android' || Platform.OS === 'web' ? Platform.OS : 'unknown';

// Optional: returns null in Expo Go / web / tests, which maps to NOT_AVAILABLE.
const native =
  platform === 'ios' || platform === 'android'
    ? requireOptionalNativeModule<NativeSecureSigner>('SecureSigner')
    : null;

const signer = createSecureSigner(native, platform);

export const isAvailable = signer.isAvailable;
export const getCapabilities = signer.getCapabilities;
export const createKey = signer.createKey;
export const getKeyInfo = signer.getKeyInfo;
export const hasKey = signer.hasKey;
export const sign = signer.sign;
export const deleteKey = signer.deleteKey;

export { SecureSignerError, isSecureSignerError, SECURE_SIGNER_ERROR_CODES } from './errors';
export type { SecureSignerErrorCode } from './errors';
export {
  SIGNING_ALGORITHM,
  PUBLIC_KEY_ENCODING,
  SIGNATURE_ENCODING,
  MAX_PAYLOAD_BYTES,
} from './types';
export type {
  AuthPolicy,
  Capabilities,
  CreateKeyOptions,
  HardwarePreference,
  KeyAttestation,
  KeyInfo,
  PublicKeyEncoding,
  SecurityLevel,
  SignatureEncoding,
  SignatureResult,
  SigningAlgorithm,
  SignOptions,
} from './types';
