import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';

import { P256_N, parseEcdsaDerSignature, parsePublicKey, VerificationError, verifySignature } from '../src/verify.ts';

const fixture = (name: string) => JSON.parse(readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8'));

function run(v: { publicKey: string; payload: string; signature: string }): 'valid' | 'invalid' | 'malformed' {
  try {
    return verifySignature({ publicKey: v.publicKey, payload: Buffer.from(v.payload, 'base64'), signature: v.signature }) ? 'valid' : 'invalid';
  } catch (e) {
    if (e instanceof VerificationError) return 'malformed';
    throw e;
  }
}

describe('fixed vectors', () => {
  for (const v of fixture('vectors.json').vectors) {
    it(v.name, () => assert.equal(run(v), v.expect));
  }
});

describe('device-captured vectors (iOS Secure Enclave / Android Keystore)', () => {
  const vectors = fixture('device-vectors.json').vectors as Array<{ name: string; platform: string; publicKey: string; payload: string; signature: string; expect: string }>;
  it('are present', { skip: vectors.length === 0 ? 'no device vectors captured yet — see docs/TESTING.md' : false }, () => {});
  for (const v of vectors) {
    it(`${v.platform}: ${v.name}`, () => {
      const der = Buffer.from(v.signature, 'base64');
      assert.equal(der[0], 0x30, 'device signatures must be DER SEQUENCE');
      assert.equal(run(v), v.expect);
    });
  }
});

describe('cross-platform public key form', () => {
  // iOS builds SPKI as fixed header + X9.63 point (ios/SecureSignerCore.swift); Android uses Key.getEncoded().
  const IOS_HEADER = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex');

  it('iOS header + raw point equals the standard SPKI encoding', () => {
    for (let i = 0; i < 20; i++) {
      const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const jwk = publicKey.export({ format: 'jwk' });
      const raw = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x!, 'base64url'), Buffer.from(jwk.y!, 'base64url')]);
      const iosSpki = Buffer.concat([IOS_HEADER, raw]).toString('base64');
      const androidSpki = publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
      assert.equal(iosSpki, androidSpki);
      const msg = Buffer.from('cross-platform');
      const sig = sign('sha256', msg, { key: privateKey, dsaEncoding: 'der' }).toString('base64');
      assert.ok(verifySignature({ publicKey: iosSpki, payload: msg, signature: sig }));
    }
  });
});

describe('strictness', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spki = publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
  const msg = Buffer.from('payload');
  const sig = sign('sha256', msg, { key: privateKey, dsaEncoding: 'der' });

  it('rejects non-minimal INTEGER encodings', () => {
    // Re-encode r with a redundant leading 0x00.
    const { r, s } = parseEcdsaDerSignature(sig);
    const enc = (n: bigint, pad: boolean) => {
      let h = n.toString(16);
      if (h.length % 2) h = '0' + h;
      let b = Buffer.from(h, 'hex');
      if (b[0]! & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
      if (pad) b = Buffer.concat([Buffer.from([0]), b]); // redundant leading zero
      return Buffer.concat([Buffer.from([0x02, b.length]), b]);
    };
    const body = Buffer.concat([enc(r, true), enc(s, false)]);
    const bad = Buffer.concat([Buffer.from([0x30, body.length]), body]);
    assert.throws(() => verifySignature({ publicKey: spki, payload: msg, signature: bad.toString('base64') }), VerificationError);
  });

  it('rejects r or s out of range', () => {
    const enc = (n: bigint) => {
      let h = n.toString(16);
      if (h.length % 2) h = '0' + h;
      let b = Buffer.from(h, 'hex');
      if (b[0]! & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
      return Buffer.concat([Buffer.from([0x02, b.length]), b]);
    };
    const body = Buffer.concat([enc(P256_N), enc(1n)]);
    assert.throws(() => parseEcdsaDerSignature(Buffer.concat([Buffer.from([0x30, body.length]), body])), VerificationError);
  });

  it('documents ECDSA malleability: (r, n-s) also verifies, so signatures are not replay keys', () => {
    const { r, s } = parseEcdsaDerSignature(sig);
    const p1363 = (a: bigint, b: bigint) => Buffer.from(a.toString(16).padStart(64, '0') + b.toString(16).padStart(64, '0'), 'hex');
    assert.ok(nodeCrypto.verify('sha256', msg, { key: publicKey, dsaEncoding: 'ieee-p1363' }, p1363(r, P256_N - s)));
  });

  it('rejects RSA keys', () => {
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
    assert.throws(() => parsePublicKey(rsa), VerificationError);
  });

  it('rejects base64 with whitespace', () => {
    assert.throws(() => verifySignature({ publicKey: spki, payload: msg, signature: sig.toString('base64') + '\n' }), VerificationError);
  });

  it('string payloads are UTF-8 with no normalization', () => {
    const nfc = 'é';
    const nfd = 'é';
    const s = sign('sha256', Buffer.from(nfc, 'utf8'), { key: privateKey, dsaEncoding: 'der' }).toString('base64');
    assert.ok(verifySignature({ publicKey: spki, payload: nfc, signature: s }));
    assert.equal(verifySignature({ publicKey: spki, payload: nfd, signature: s }), false);
  });
});
