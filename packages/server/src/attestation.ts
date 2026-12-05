import { timingSafeEqual, X509Certificate } from 'node:crypto';

import {
  DerError,
  expect,
  oidToString,
  readChildren,
  readEnumerated,
  readInteger,
  readSingle,
  type Tlv,
} from './der.ts';
import { decodeBase64Strict, VerificationError } from './verify.ts';

export const KEY_ATTESTATION_OID = '1.3.6.1.4.1.11129.2.1.17';

export type SecurityLevelName = 'Software' | 'TrustedEnvironment' | 'StrongBox' | 'Unknown';
export type VerifiedBootState = 'Verified' | 'SelfSigned' | 'Unverified' | 'Failed' | 'Unknown';

export type AuthorizationList = {
  purposes: number[];
  algorithm?: number;
  keySize?: number;
  digests: number[];
  ecCurve?: number;
  noAuthRequired: boolean;
  userAuthType?: number;
  authTimeout?: number;
  unlockedDeviceRequired: boolean;
  rootOfTrust?: { deviceLocked: boolean; verifiedBootState: VerifiedBootState };
};

export type KeyDescription = {
  attestationVersion: number;
  attestationSecurityLevel: SecurityLevelName;
  keymasterSecurityLevel: SecurityLevelName;
  attestationChallenge: Buffer;
  softwareEnforced: AuthorizationList;
  hardwareEnforced: AuthorizationList;
};

// Keymaster / KeyMint tag numbers and values (Android key attestation schema).
const TAG = {
  purpose: 1,
  algorithm: 2,
  keySize: 3,
  digest: 5,
  ecCurve: 10,
  noAuthRequired: 503,
  userAuthType: 504,
  authTimeout: 505,
  unlockedDeviceRequired: 509,
  rootOfTrust: 704,
} as const;
export const KM = {
  PURPOSE_SIGN: 2,
  ALGORITHM_EC: 3,
  DIGEST_SHA256: 4,
  EC_CURVE_P256: 1,
  AUTH_FINGERPRINT: 2, // HardwareAuthenticatorType bit for biometrics
} as const;

function levelName(n: number): SecurityLevelName {
  return n === 0 ? 'Software' : n === 1 ? 'TrustedEnvironment' : n === 2 ? 'StrongBox' : 'Unknown';
}

function bootState(n: number): VerifiedBootState {
  return (['Verified', 'SelfSigned', 'Unverified', 'Failed'] as const)[n] ?? 'Unknown';
}

function smallInt(t: Tlv | undefined): number {
  const n = readInteger(t, false);
  if (n > BigInt(Number.MAX_SAFE_INTEGER)) throw new DerError('integer too large');
  return Number(n);
}

function parseAuthorizationList(list: Tlv): AuthorizationList {
  const out: AuthorizationList = { purposes: [], digests: [], noAuthRequired: false, unlockedDeviceRequired: false };
  for (const item of readChildren(expect(list, 0, 0x10, 'AuthorizationList'))) {
    if (item.cls !== 2) continue; // all fields are [n] EXPLICIT
    const inner = readChildren(item)[0];
    switch (item.tag) {
      case TAG.purpose:
        out.purposes = readChildren(expect(inner, 0, 0x11, 'SET')).map(smallInt);
        break;
      case TAG.algorithm:
        out.algorithm = smallInt(inner);
        break;
      case TAG.keySize:
        out.keySize = smallInt(inner);
        break;
      case TAG.digest:
        out.digests = readChildren(expect(inner, 0, 0x11, 'SET')).map(smallInt);
        break;
      case TAG.ecCurve:
        out.ecCurve = smallInt(inner);
        break;
      case TAG.noAuthRequired:
        out.noAuthRequired = true;
        break;
      case TAG.userAuthType:
        out.userAuthType = smallInt(inner);
        break;
      case TAG.authTimeout:
        out.authTimeout = smallInt(inner);
        break;
      case TAG.unlockedDeviceRequired:
        out.unlockedDeviceRequired = true;
        break;
      case TAG.rootOfTrust: {
        const rot = readChildren(expect(inner, 0, 0x10, 'RootOfTrust'));
        const locked = expect(rot[1], 0, 0x01, 'BOOLEAN').value;
        out.rootOfTrust = { deviceLocked: locked[0] === 0xff, verifiedBootState: bootState(readEnumerated(rot[2])) };
        break;
      }
      default:
        break;
    }
  }
  return out;
}

/** Parse the KeyDescription extension (OID 1.3.6.1.4.1.11129.2.1.17) from a DER certificate. */
export function parseKeyDescription(certDer: Uint8Array): KeyDescription {
  try {
    const cert = readChildren(expect(readSingle(certDer), 0, 0x10, 'Certificate'));
    const tbs = readChildren(expect(cert[0], 0, 0x10, 'TBSCertificate'));
    const extWrapper = tbs.find((t) => t.cls === 2 && t.tag === 3);
    if (!extWrapper) throw new DerError('certificate has no extensions');
    const exts = readChildren(expect(readChildren(extWrapper)[0], 0, 0x10, 'Extensions'));
    for (const ext of exts) {
      const parts = readChildren(ext);
      if (oidToString(parts[0]!) !== KEY_ATTESTATION_OID) continue;
      const octets = expect(parts[parts.length - 1], 0, 0x04, 'OCTET STRING').value;
      const kd = readChildren(expect(readSingle(octets), 0, 0x10, 'KeyDescription'));
      return {
        attestationVersion: smallInt(kd[0]),
        attestationSecurityLevel: levelName(readEnumerated(kd[1])),
        keymasterSecurityLevel: levelName(readEnumerated(kd[3])),
        attestationChallenge: Buffer.from(expect(kd[4], 0, 0x04, 'attestationChallenge').value),
        softwareEnforced: parseAuthorizationList(kd[6]!),
        hardwareEnforced: parseAuthorizationList(kd[7]!),
      };
    }
    throw new DerError('key attestation extension not found');
  } catch (e) {
    if (e instanceof DerError) throw new VerificationError('BAD_ATTESTATION', `attestation parse failed: ${e.message}`);
    throw e;
  }
}

export type AttestationPolicy = {
  /** Require StrongBox instead of accepting TEE. Default false. */
  requireStrongBox?: boolean;
  /** Require a locked bootloader and Verified boot state. Default true. */
  requireVerifiedBoot?: boolean;
};

export type VerifyAttestationInput = {
  /** base64 DER certificates, leaf first (KeyInfo.attestation.certificateChain). */
  certificateChain: string[];
  /** The exact challenge the server issued for this enrollment. */
  challenge: Uint8Array | string;
  /** The SPKI the device registered; must equal the leaf certificate key. */
  expectedPublicKey: string;
  /**
   * PEM root certificates you trust. Use Google's hardware attestation roots from
   * https://developer.android.com/privacy-and-security/security-key-attestation —
   * they are deliberately not bundled so you control rotation.
   */
  trustedRootsPem: string[];
  /** Revocation check against https://android.googleapis.com/attestation/status (serial in lowercase hex). */
  isRevoked?: (serialNumberHex: string) => boolean | Promise<boolean>;
  policy?: AttestationPolicy;
  now?: Date;
};

export type AttestationResult = {
  securityLevel: 'StrongBox' | 'TrustedEnvironment';
  keyDescription: KeyDescription;
};

function fail(message: string): never {
  throw new VerificationError('ATTESTATION_REJECTED', message);
}

/**
 * Verify an Android key attestation chain and enforce the @secure-signing/react-native key policy:
 * hardware-backed EC P-256, sign-only, SHA-256, user authentication with biometrics on
 * every use, bound to the server challenge and to the enrolled public key.
 */
export async function verifyAndroidKeyAttestation(input: VerifyAttestationInput): Promise<AttestationResult> {
  const { policy = {} } = input;
  const now = input.now ?? new Date();
  if (!Array.isArray(input.certificateChain) || input.certificateChain.length < 2) fail('certificate chain too short');
  if (input.trustedRootsPem.length === 0) fail('no trusted roots configured');

  const ders = input.certificateChain.map((c, i) => decodeBase64Strict(c, `certificateChain[${i}]`));
  let certs: X509Certificate[];
  try {
    certs = ders.map((d) => new X509Certificate(d));
  } catch {
    fail('certificate chain contains an invalid certificate');
  }
  const roots = input.trustedRootsPem.map((p) => new X509Certificate(p));

  for (let i = 0; i < certs.length; i++) {
    const c = certs[i]!;
    if (new Date(c.validFrom) > now || new Date(c.validTo) < now) {
      // Android leaf certificates commonly carry fixed validity; only enforce on intermediates/root.
      if (i > 0) fail(`certificate ${i} is outside its validity period`);
    }
    if (i + 1 < certs.length && !c.verify(certs[i + 1]!.publicKey)) fail(`certificate ${i} is not signed by certificate ${i + 1}`);
    if (input.isRevoked && (await input.isRevoked(c.serialNumber.toLowerCase()))) fail(`certificate ${i} is revoked`);
  }
  const top = certs[certs.length - 1]!;
  const anchored = roots.some((r) => r.raw.equals(top.raw) || (top.checkIssued(r) && top.verify(r.publicKey)));
  if (!anchored) fail('chain does not end at a trusted root');

  const leaf = certs[0]!;
  const expected = decodeBase64Strict(input.expectedPublicKey, 'expectedPublicKey');
  const leafSpki = Buffer.from(leaf.publicKey.export({ format: 'der', type: 'spki' }));
  if (!leafSpki.equals(expected)) fail('attested key does not match the enrolled public key');

  const kd = parseKeyDescription(ders[0]!);
  const challenge = typeof input.challenge === 'string' ? Buffer.from(input.challenge, 'utf8') : Buffer.from(input.challenge);
  if (kd.attestationChallenge.length !== challenge.length || !timingSafeEqual(kd.attestationChallenge, challenge)) {
    fail('attestation challenge mismatch');
  }

  for (const level of [kd.attestationSecurityLevel, kd.keymasterSecurityLevel]) {
    if (level !== 'TrustedEnvironment' && level !== 'StrongBox') fail(`key is not hardware-backed (${level})`);
  }
  if (policy.requireStrongBox && kd.keymasterSecurityLevel !== 'StrongBox') fail('StrongBox required');

  const hw = kd.hardwareEnforced;
  if (hw.algorithm !== KM.ALGORITHM_EC) fail('key algorithm is not EC');
  if (hw.ecCurve !== undefined && hw.ecCurve !== KM.EC_CURVE_P256) fail('key curve is not P-256');
  if (hw.purposes.length !== 1 || hw.purposes[0] !== KM.PURPOSE_SIGN) fail('key purpose must be SIGN only');
  if (!hw.digests.includes(KM.DIGEST_SHA256)) fail('key does not allow SHA-256');
  if (hw.noAuthRequired || kd.softwareEnforced.noAuthRequired) fail('key does not require user authentication');
  if (hw.userAuthType === undefined || (hw.userAuthType & KM.AUTH_FINGERPRINT) === 0) fail('key is not bound to biometric authentication');
  if (hw.authTimeout !== undefined && hw.authTimeout !== 0) fail('key has an authentication validity window');

  if (policy.requireVerifiedBoot !== false) {
    const rot = hw.rootOfTrust;
    if (!rot || !rot.deviceLocked || rot.verifiedBootState !== 'Verified') fail('device boot state is not verified');
  }

  return { securityLevel: kd.keymasterSecurityLevel as AttestationResult['securityLevel'], keyDescription: kd };
}
