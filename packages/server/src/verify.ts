import { createPublicKey, verify as nodeVerify, type KeyObject } from 'node:crypto';

import { DerError, expect, readChildren, readInteger, readSingle } from './der.ts';

export const SIGNING_ALGORITHM = 'ECDSA-P256-SHA256';
export const PUBLIC_KEY_ENCODING = 'spki-der-base64';
export const SIGNATURE_ENCODING = 'ecdsa-der-base64';

/** Order of the P-256 group. */
export const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

const B64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export class VerificationError extends Error {
  readonly reason: string;
  constructor(reason: string, message: string) {
    super(message);
    this.name = 'VerificationError';
    this.reason = reason;
  }
}

/** Strict standard base64 (padded). Rejects URL-safe, whitespace and non-canonical padding. */
export function decodeBase64Strict(s: string, what: string): Buffer {
  if (typeof s !== 'string' || s.length === 0 || !B64.test(s)) {
    throw new VerificationError('BAD_ENCODING', `${what} is not canonical base64`);
  }
  const buf = Buffer.from(s, 'base64');
  if (buf.toString('base64') !== s) throw new VerificationError('BAD_ENCODING', `${what} is not canonical base64`);
  return buf;
}

/**
 * Parse a `spki-der-base64` public key and require EC P-256.
 * Call once at enrollment and store the base64 string; never accept another curve or RSA.
 */
export function parsePublicKey(spkiBase64: string): KeyObject {
  const der = decodeBase64Strict(spkiBase64, 'publicKey');
  let key: KeyObject;
  try {
    key = createPublicKey({ key: der, format: 'der', type: 'spki' });
  } catch {
    throw new VerificationError('BAD_PUBLIC_KEY', 'publicKey is not a valid SubjectPublicKeyInfo');
  }
  if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
    throw new VerificationError('BAD_PUBLIC_KEY', 'publicKey must be EC P-256');
  }
  // Re-export must round-trip exactly: rejects compressed points and alternate encodings.
  if (!Buffer.from(key.export({ format: 'der', type: 'spki' })).equals(der)) {
    throw new VerificationError('BAD_PUBLIC_KEY', 'publicKey is not in canonical uncompressed SPKI form');
  }
  return key;
}

/**
 * Strictly parse a DER ECDSA signature: SEQUENCE { INTEGER r, INTEGER s }, minimal
 * encodings, no trailing data, 0 < r,s < n. Raw r||s (IEEE P1363) is rejected.
 */
export function parseEcdsaDerSignature(sig: Uint8Array): { r: bigint; s: bigint } {
  try {
    const seq = expect(readSingle(sig), 0, 0x10, 'SEQUENCE');
    const parts = readChildren(seq);
    if (parts.length !== 2) throw new DerError('expected exactly two INTEGERs');
    const r = readInteger(parts[0]);
    const s = readInteger(parts[1]);
    if (r <= 0n || r >= P256_N || s <= 0n || s >= P256_N) throw new DerError('r or s out of range');
    return { r, s };
  } catch (e) {
    if (e instanceof DerError) throw new VerificationError('BAD_SIGNATURE_ENCODING', `signature is not strict DER: ${e.message}`);
    throw e;
  }
}

export type VerifyInput = {
  /** `spki-der-base64` stored at enrollment, or a KeyObject from parsePublicKey. */
  publicKey: string | KeyObject;
  /** The exact bytes the server created. Strings are UTF-8 encoded. */
  payload: Uint8Array | string;
  /** `ecdsa-der-base64` from the device. */
  signature: string;
};

/**
 * Verify an @secure-signing/react-native signature. Returns true only for a strict-DER
 * ECDSA-P256-SHA256 signature over exactly `payload`. Throws VerificationError for
 * malformed inputs so callers can distinguish "bad request" from "wrong signature".
 */
export function verifySignature(input: VerifyInput): boolean {
  const key = typeof input.publicKey === 'string' ? parsePublicKey(input.publicKey) : input.publicKey;
  const payload = typeof input.payload === 'string' ? Buffer.from(input.payload, 'utf8') : input.payload;
  const sig = decodeBase64Strict(input.signature, 'signature');
  parseEcdsaDerSignature(sig);
  return nodeVerify('sha256', payload, { key, dsaEncoding: 'der' }, sig);
}
