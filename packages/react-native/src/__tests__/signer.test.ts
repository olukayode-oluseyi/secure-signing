import { verify } from 'crypto';

import { base64Encode, utf8Encode } from '../encoding';
import { SECURE_SIGNER_ERROR_CODES, SecureSignerError, toSecureSignerError } from '../errors';
import { createSecureSigner } from '../signer';
import { MAX_PAYLOAD_BYTES } from '../types';
import { FakeNative } from './fakeNative';

const expectCode = async (p: Promise<unknown>, code: string) => {
  await expect(p).rejects.toBeInstanceOf(SecureSignerError);
  await expect(p).rejects.toMatchObject({ code });
};

const setup = () => {
  const native = new FakeNative();
  return { native, signer: createSecureSigner(native, 'android') };
};
const prompt = 'Confirm it is you';
const last = <T>(a: T[]): T => a[a.length - 1]!;

describe('availability (Expo Go / web)', () => {
  const signer = createSecureSigner(null, 'ios');
  it('reports unavailable instead of throwing', async () => {
    expect(await signer.isAvailable()).toBe(false);
    expect((await signer.getCapabilities()).biometricAuthenticationAvailable).toBe(false);
  });
  it('every operation fails with NOT_AVAILABLE and an Expo Go hint', async () => {
    await expectCode(signer.createKey({ keyId: 'k' }), 'NOT_AVAILABLE');
    await expect(signer.sign({ keyId: 'k', payload: 'x', promptMessage: prompt })).rejects.toThrow(/Expo Go/);
    await expectCode(createSecureSigner(null, 'web').hasKey('k'), 'NOT_AVAILABLE');
  });
});

describe('argument validation', () => {
  const { signer, native } = setup();
  it.each(['', 'a'.repeat(65), 'has space', 'slash/id', 'ключ', 'new\nline'])('rejects keyId %j', async (keyId) => {
    await expectCode(signer.createKey({ keyId }), 'INVALID_ARGUMENT');
    await expectCode(signer.hasKey(keyId), 'INVALID_ARGUMENT');
    await expectCode(signer.sign({ keyId, payload: 'x', promptMessage: prompt }), 'INVALID_ARGUMENT');
  });
  it('rejects non-string keyIds', async () => {
    await expectCode(signer.getKeyInfo(undefined as never), 'INVALID_ARGUMENT');
    await expectCode(signer.deleteKey(1 as never), 'INVALID_ARGUMENT');
  });
  it('has no way to create a key without authentication', async () => {
    await expectCode(signer.createKey({ keyId: 'k', authPolicy: 'none' as never }), 'INVALID_ARGUMENT');
    // The v1-brief option `requireBiometrics: false` does not exist; it is ignored and the key stays biometric.
    await signer.createKey({ keyId: 'legacy', requireBiometrics: false } as never);
    expect((last(native.calls).args as { authPolicy: string }).authPolicy).toBe('biometry-current-set');
  });
  it('validates other createKey options', async () => {
    await expectCode(signer.createKey({ keyId: 'k', hardware: 'tee' as never }), 'INVALID_ARGUMENT');
    await expectCode(signer.createKey({ keyId: 'k', allowNonHardwareKey: 'yes' as never }), 'INVALID_ARGUMENT');
    await expectCode(signer.createKey({ keyId: 'k', attestationChallenge: '' }), 'INVALID_ARGUMENT');
    await expectCode(signer.createKey({ keyId: 'k', attestationChallenge: new Uint8Array(129) }), 'INVALID_ARGUMENT');
    await expectCode(signer.createKey(null as never), 'INVALID_ARGUMENT');
  });
  it('requires a prompt message', async () => {
    await expectCode(signer.sign({ keyId: 'k', payload: 'x' } as never), 'INVALID_ARGUMENT');
    await expectCode(signer.sign({ keyId: 'k', payload: 'x', promptMessage: '   ' }), 'INVALID_ARGUMENT');
    await expectCode(signer.sign({ keyId: 'k', payload: 'x', promptMessage: 'x'.repeat(257) }), 'INVALID_ARGUMENT');
  });
  it('rejects empty and oversized payloads before reaching native', async () => {
    const before = native.calls.length;
    await expectCode(signer.sign({ keyId: 'k', payload: '', promptMessage: prompt }), 'INVALID_ARGUMENT');
    await expectCode(signer.sign({ keyId: 'k', payload: new Uint8Array(MAX_PAYLOAD_BYTES + 1), promptMessage: prompt }), 'PAYLOAD_TOO_LARGE');
    expect(native.calls.length).toBe(before);
  });
});

describe('payload conversion', () => {
  it.each(['hello', 'approve ₦125,000 → Adé', '🚀🔐', 'é', 'é', '{"b":1,  "a":2}\n', '\u0000nul'])(
    'UTF-8 encodes %j exactly like Buffer',
    (s) => {
      expect(Buffer.from(utf8Encode(s)).equals(Buffer.from(s, 'utf8'))).toBe(true);
    },
  );
  it('does not normalize Unicode (NFC and NFD stay different)', () => {
    expect(Buffer.from(utf8Encode('é'))).not.toEqual(Buffer.from(utf8Encode('é')));
  });
  it('rejects lone surrogates instead of silently replacing them', () => {
    expect(() => utf8Encode('a\ud800b')).toThrow(SecureSignerError);
    expect(() => utf8Encode('\udc00')).toThrow(SecureSignerError);
  });
  it('base64 matches Buffer for many lengths', () => {
    for (let n = 0; n < 70; n++) {
      const b = Uint8Array.from({ length: n }, (_, i) => (i * 37 + n) & 0xff);
      expect(base64Encode(b)).toBe(Buffer.from(b).toString('base64'));
    }
  });
  it('never JSON-serializes objects', async () => {
    const { signer } = setup();
    for (const payload of [{ text: 'hi' }, ['a'], 42, null, undefined, new ArrayBuffer(2)]) {
      await expectCode(signer.sign({ keyId: 'k', payload: payload as never, promptMessage: prompt }), 'INVALID_ARGUMENT');
    }
  });
  it('signs JSON text byte-for-byte without reformatting', async () => {
    const { signer, native } = setup();
    await signer.createKey({ keyId: 'k' });
    const json = '{"b":1,  "a":2.50}';
    const r = await signer.sign({ keyId: 'k', payload: json, promptMessage: prompt });
    const sent = Buffer.from((last(native.calls).args as { payload: string }).payload, 'base64').toString('utf8');
    expect(sent).toBe(json);
    expect(verify('sha256', Buffer.from(json), { key: native.publicKeyObject('k'), dsaEncoding: 'der' }, Buffer.from(r.signature, 'base64'))).toBe(true);
  });
  it('copies Uint8Array payloads so later mutation cannot change what is signed', async () => {
    const { signer, native } = setup();
    await signer.createKey({ keyId: 'k' });
    let release!: () => void;
    native.gate = new Promise((r) => (release = r));
    const bytes = new Uint8Array([1, 2, 3]);
    const p = signer.sign({ keyId: 'k', payload: bytes, promptMessage: prompt });
    bytes[0] = 99;
    release();
    const r = await p;
    expect(verify('sha256', Buffer.from([1, 2, 3]), { key: native.publicKeyObject('k'), dsaEncoding: 'der' }, Buffer.from(r.signature, 'base64'))).toBe(true);
  });
});

describe('key lifecycle', () => {
  it('create → info → sign → delete', async () => {
    const { signer, native } = setup();
    const info = await signer.createKey({ keyId: 'device-1' });
    expect(info).toMatchObject({
      keyId: 'device-1',
      algorithm: 'ECDSA-P256-SHA256',
      publicKeyEncoding: 'spki-der-base64',
      signatureEncoding: 'ecdsa-der-base64',
      authPolicy: 'biometry-current-set',
      hardwareBacked: true,
      securityLevel: 'strongbox',
      attestation: null,
    });
    expect(native.calls[0]!.args).toMatchObject({ hardware: 'strongbox-preferred', allowNonHardwareKey: false });
    expect(await signer.hasKey('device-1')).toBe(true);
    expect((await signer.getKeyInfo('device-1'))?.publicKey).toBe(info.publicKey);

    const res = await signer.sign({ keyId: 'device-1', payload: 'approve', promptMessage: prompt });
    expect(res).toEqual({ keyId: 'device-1', signature: expect.any(String), algorithm: 'ECDSA-P256-SHA256', signatureEncoding: 'ecdsa-der-base64' });
    expect(Buffer.from(res.signature, 'base64')[0]).toBe(0x30);

    await signer.deleteKey('device-1');
    expect(await signer.hasKey('device-1')).toBe(false);
    expect(await signer.getKeyInfo('device-1')).toBeNull();
    await expectCode(signer.sign({ keyId: 'device-1', payload: 'x', promptMessage: prompt }), 'KEY_NOT_FOUND');
  });

  it('never overwrites an existing key', async () => {
    const { signer } = setup();
    const a = await signer.createKey({ keyId: 'k' });
    await expectCode(signer.createKey({ keyId: 'k' }), 'KEY_ALREADY_EXISTS');
    expect((await signer.getKeyInfo('k'))?.publicKey).toBe(a.publicKey);
  });

  it('signs with exactly the requested key', async () => {
    const { signer, native } = setup();
    await signer.createKey({ keyId: 'a' });
    await signer.createKey({ keyId: 'b' });
    const r = await signer.sign({ keyId: 'b', payload: 'x', promptMessage: prompt });
    const ok = (k: string) => verify('sha256', Buffer.from('x'), { key: native.publicKeyObject(k), dsaEncoding: 'der' }, Buffer.from(r.signature, 'base64'));
    expect(ok('b')).toBe(true);
    expect(ok('a')).toBe(false);
  });

  it('passes the attestation challenge as base64 and returns the chain', async () => {
    const { signer, native } = setup();
    native.extraFields = { attestationChain: ['MAEC', 'MAED'] };
    const info = await signer.createKey({ keyId: 'k', attestationChallenge: 'nonce-1' });
    expect((native.calls[0]!.args as { attestationChallenge: string }).attestationChallenge).toBe(Buffer.from('nonce-1').toString('base64'));
    expect(info.attestation).toEqual({ format: 'android-key', certificateChain: ['MAEC', 'MAED'] });
    expect((await signer.getKeyInfo('k'))?.attestation).toBeNull();
  });
});

describe('no private key material in results', () => {
  it('drops unexpected native fields', async () => {
    const { signer, native } = setup();
    native.extraFields = { privateKey: 'SECRET', d: 'SECRET', rawKey: 'SECRET' };
    const info = await signer.createKey({ keyId: 'k' });
    const sig = await signer.sign({ keyId: 'k', payload: 'x', promptMessage: prompt });
    expect(Object.keys(info).sort()).toEqual(
      ['algorithm', 'attestation', 'authPolicy', 'hardwareBacked', 'keyId', 'publicKey', 'publicKeyEncoding', 'securityLevel', 'signatureEncoding'].sort(),
    );
    expect(Object.keys(sig).sort()).toEqual(['algorithm', 'keyId', 'signature', 'signatureEncoding']);
    expect(JSON.stringify([info, sig, await signer.getKeyInfo('k')])).not.toMatch(/SECRET|private/i);
  });

  it('rejects malformed native output', async () => {
    const { signer, native } = setup();
    native.extraFields = { publicKey: 'not base64!' };
    await expectCode(signer.createKey({ keyId: 'k' }), 'UNKNOWN');
    native.extraFields = { keyId: 'other' };
    await expectCode(signer.getKeyInfo('k'), 'UNKNOWN');
  });

  it('never trusts an unknown hardware claim', async () => {
    const { signer, native } = setup();
    native.extraFields = { hardwareBacked: 'yes', securityLevel: 'titan' };
    const info = await signer.createKey({ keyId: 'k' });
    expect(info.hardwareBacked).toBe('unknown');
    expect(info.securityLevel).toBe('unknown');
  });
});

describe('error mapping', () => {
  it.each([
    'AUTHENTICATION_CANCELLED',
    'AUTHENTICATION_FAILED',
    'AUTHENTICATION_LOCKED_OUT',
    'KEY_INVALIDATED',
    'DEVICE_LOCKED',
    'BIOMETRICS_NOT_ENROLLED',
  ])('surfaces %s from sign() with platform detail', async (code) => {
    const { signer, native } = setup();
    await signer.createKey({ keyId: 'k' });
    native.nextAuth = { code, message: `something happened [platform:LAError.-2]` };
    const e = await signer.sign({ keyId: 'k', payload: 'x', promptMessage: prompt }).catch((x) => x);
    expect(e).toBeInstanceOf(SecureSignerError);
    expect(e.code).toBe(code);
    expect(e.platformCode).toBe('LAError.-2');
    expect(e.message).toBe('something happened');
  });

  it('maps unknown and raw errors to UNKNOWN', () => {
    expect(toSecureSignerError({ code: 'E_WEIRD', message: 'x' })).toMatchObject({ code: 'UNKNOWN', platformCode: 'E_WEIRD' });
    expect(toSecureSignerError(new Error('boom')).code).toBe('UNKNOWN');
    expect(toSecureSignerError(undefined).code).toBe('UNKNOWN');
    expect(toSecureSignerError({ code: 'ERR_KEY_NOT_FOUND', message: 'x' }).code).toBe('KEY_NOT_FOUND');
  });

  it('error codes are a stable, documented list', () => {
    expect(SECURE_SIGNER_ERROR_CODES).toMatchSnapshot();
  });
});

describe('concurrency', () => {
  it('allows only one prompt at a time', async () => {
    const { signer, native } = setup();
    await signer.createKey({ keyId: 'k' });
    let release!: () => void;
    native.gate = new Promise((r) => (release = r));
    const first = signer.sign({ keyId: 'k', payload: 'a', promptMessage: prompt });
    await expectCode(signer.sign({ keyId: 'k', payload: 'b', promptMessage: prompt }), 'AUTHENTICATION_IN_PROGRESS');
    release();
    await first;
    native.gate = null;
    await expect(signer.sign({ keyId: 'k', payload: 'c', promptMessage: prompt })).resolves.toBeDefined();
  });

  it('releases the lock after a failure', async () => {
    const { signer, native } = setup();
    await signer.createKey({ keyId: 'k' });
    native.nextAuth = { code: 'AUTHENTICATION_CANCELLED', message: 'cancel' };
    await expectCode(signer.sign({ keyId: 'k', payload: 'a', promptMessage: prompt }), 'AUTHENTICATION_CANCELLED');
    await expect(signer.sign({ keyId: 'k', payload: 'a', promptMessage: prompt })).resolves.toBeDefined();
  });
});
