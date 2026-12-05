import { SecureSignerError } from './errors';

/**
 * Strict UTF-8 encoder. Unlike TextEncoder, lone surrogates are rejected instead
 * of being silently replaced with U+FFFD, so the signed bytes always correspond
 * exactly to the string the caller passed. No Unicode normalization is applied.
 */
export function utf8Encode(input: string): Uint8Array {
  const out: number[] = [];
  for (let i = 0; i < input.length; i++) {
    let cp = input.charCodeAt(i);
    if (cp >= 0xd800 && cp <= 0xdbff) {
      const next = i + 1 < input.length ? input.charCodeAt(i + 1) : -1;
      if (next < 0xdc00 || next > 0xdfff) {
        throw new SecureSignerError('INVALID_ARGUMENT', 'payload contains an unpaired surrogate and is not valid UTF-16');
      }
      cp = 0x10000 + ((cp - 0xd800) << 10) + (next - 0xdc00);
      i++;
    } else if (cp >= 0xdc00 && cp <= 0xdfff) {
      throw new SecureSignerError('INVALID_ARGUMENT', 'payload contains an unpaired surrogate and is not valid UTF-16');
    }
    if (cp < 0x80) out.push(cp);
    else if (cp < 0x800) out.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    else if (cp < 0x10000) out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    else out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
  }
  return Uint8Array.from(out);
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/** Standard base64 with padding. Transport encoding only; not cryptography. */
export function base64Encode(bytes: Uint8Array): string {
  let out = '';
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out += B64[(n >> 18) & 63]! + B64[(n >> 12) & 63]! + B64[(n >> 6) & 63]! + B64[n & 63]!;
  }
  const rem = bytes.length - i;
  if (rem === 1) {
    const n = bytes[i]! << 16;
    out += B64[(n >> 18) & 63]! + B64[(n >> 12) & 63]! + '==';
  } else if (rem === 2) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8);
    out += B64[(n >> 18) & 63]! + B64[(n >> 12) & 63]! + B64[(n >> 6) & 63]! + '=';
  }
  return out;
}

const B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export function isCanonicalBase64(s: unknown): s is string {
  return typeof s === 'string' && s.length > 0 && B64_RE.test(s);
}

/** Convert the caller's payload to bytes. Only `string` and `Uint8Array` are accepted: objects are never JSON-serialized. */
export function payloadToBytes(payload: unknown): Uint8Array {
  if (typeof payload === 'string') return utf8Encode(payload);
  if (payload instanceof Uint8Array) return new Uint8Array(payload); // defensive copy
  throw new SecureSignerError(
    'INVALID_ARGUMENT',
    'payload must be a string or Uint8Array; objects are not serialized automatically (sign the server-provided bytes)',
  );
}
