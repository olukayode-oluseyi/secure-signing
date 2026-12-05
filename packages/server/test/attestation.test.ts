import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';

import { parseKeyDescription, verifyAndroidKeyAttestation } from '../src/attestation.ts';
import { VerificationError } from '../src/verify.ts';

const fx = JSON.parse(readFileSync(new URL('./fixtures/android-attestation.json', import.meta.url), 'utf8'));
const input = (name: string, extra: Record<string, unknown> = {}) => ({
  certificateChain: fx.cases[name].certificateChain as string[],
  expectedPublicKey: fx.cases[name].publicKey as string,
  challenge: fx.challenge as string,
  trustedRootsPem: fx.trustedRootsPem as string[],
  ...extra,
});
const rejects = (p: Promise<unknown>, re: RegExp) =>
  assert.rejects(p, (e: unknown) => e instanceof VerificationError && re.test(e.message));

describe('Android key attestation (fake test root)', () => {
  it('parses the KeyDescription', () => {
    const kd = parseKeyDescription(Buffer.from(fx.cases.tee.certificateChain[0], 'base64'));
    assert.equal(kd.attestationSecurityLevel, 'TrustedEnvironment');
    assert.equal(kd.attestationChallenge.toString(), fx.challenge);
    assert.deepEqual(kd.hardwareEnforced.purposes, [2]);
    assert.equal(kd.hardwareEnforced.userAuthType, 2);
    assert.equal(kd.hardwareEnforced.rootOfTrust?.verifiedBootState, 'Verified');
  });

  it('accepts a TEE key that meets policy', async () => {
    const r = await verifyAndroidKeyAttestation(input('tee'));
    assert.equal(r.securityLevel, 'TrustedEnvironment');
  });

  it('accepts StrongBox and can require it', async () => {
    assert.equal((await verifyAndroidKeyAttestation(input('strongbox', { policy: { requireStrongBox: true } }))).securityLevel, 'StrongBox');
    await rejects(verifyAndroidKeyAttestation(input('tee', { policy: { requireStrongBox: true } })), /StrongBox required/);
  });

  it('rejects software keys', () => rejects(verifyAndroidKeyAttestation(input('software')), /not hardware-backed/));
  it('rejects keys without user auth', () => rejects(verifyAndroidKeyAttestation(input('noAuthRequired')), /require user authentication/));
  it('rejects non-biometric auth', () => rejects(verifyAndroidKeyAttestation(input('passwordOnly')), /biometric/));
  it('rejects an auth validity window', () => rejects(verifyAndroidKeyAttestation(input('authWindow')), /validity window/));
  it('rejects extra purposes', () => rejects(verifyAndroidKeyAttestation(input('extraPurpose')), /SIGN only/));
  it('rejects unlocked bootloader by default', () => rejects(verifyAndroidKeyAttestation(input('unlockedBootloader')), /boot state/));
  it('allows unlocked bootloader only when policy says so', async () => {
    await verifyAndroidKeyAttestation(input('unlockedBootloader', { policy: { requireVerifiedBoot: false } }));
  });

  it('rejects a wrong challenge', () => rejects(verifyAndroidKeyAttestation(input('tee', { challenge: 'other' })), /challenge mismatch/));
  it('rejects a chain for a different public key', () =>
    rejects(verifyAndroidKeyAttestation(input('tee', { expectedPublicKey: fx.cases.strongbox.publicKey })), /does not match/));
  it('rejects an untrusted root', () =>
    rejects(verifyAndroidKeyAttestation(input('tee', { trustedRootsPem: [] })), /no trusted roots/));
  it('rejects a broken chain', () => {
    const chain = [...fx.cases.tee.certificateChain];
    chain[1] = fx.cases.strongbox.certificateChain[0];
    return rejects(verifyAndroidKeyAttestation(input('tee', { certificateChain: chain })), /not signed by/);
  });
  it('consults the revocation callback', () =>
    rejects(verifyAndroidKeyAttestation(input('tee', { isRevoked: async () => true })), /revoked/));
});
