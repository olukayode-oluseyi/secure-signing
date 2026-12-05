import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { beforeEach, describe, it } from 'node:test';

import { approvePayout, type ApprovalAuditRecord, type ApprovalStore, type DeviceKey, type PendingPayout } from '../src/approval.ts';
import { buildPayoutApprovalPayload } from '../src/payload.ts';
import { P256_N, parseEcdsaDerSignature } from '../src/verify.ts';

/** In-memory store with atomic semantics (single-threaded JS). A real server uses DB transactions. */
class MemoryStore implements ApprovalStore {
  sessions = new Map<string, string>();
  keys = new Map<string, DeviceKey>();
  payouts = new Map<string, PendingPayout>();
  usedNonces = new Set<string>();
  audit: ApprovalAuditRecord[] = [];
  async getSessionUserId(t: string) { return this.sessions.get(t) ?? null; }
  async getDeviceKey(k: string) { return this.keys.get(k) ?? null; }
  async getPayout(p: string) { return this.payouts.get(p) ?? null; }
  async consumeNonce(n: string) {
    if (this.usedNonces.has(n)) return false;
    this.usedNonces.add(n);
    return true;
  }
  async markApproved(id: string, record: ApprovalAuditRecord) {
    const p = this.payouts.get(id);
    if (!p || p.status !== 'pending') return false;
    p.status = 'approved';
    this.audit.push(record);
    return true;
  }
}

// Simulated device: in production this key lives in the Secure Enclave / Keystore.
const device = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const devicePublicKey = device.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
const deviceSign = (bytes: Buffer) => sign('sha256', bytes, { key: device.privateKey, dsaEncoding: 'der' }).toString('base64');

const NOW = new Date('2026-12-04T12:00:00Z');
let store: MemoryStore;
let payloadBytes: Buffer;

function req(overrides: Partial<Parameters<typeof approvePayout>[1]> = {}) {
  return {
    sessionToken: 'sess-alice',
    payoutId: 'po_1',
    keyId: 'alice-phone',
    payload: payloadBytes.toString('base64'),
    signature: deviceSign(payloadBytes),
    ...overrides,
  };
}

beforeEach(() => {
  store = new MemoryStore();
  store.sessions.set('sess-alice', 'alice');
  store.sessions.set('sess-bob', 'bob');
  store.keys.set('alice-phone', { keyId: 'alice-phone', userId: 'alice', deviceId: 'd1', publicKey: devicePublicKey, status: 'active' });
  store.keys.set('bob-phone', { keyId: 'bob-phone', userId: 'bob', deviceId: 'd2', publicKey: devicePublicKey, status: 'active' });
  const nonce = randomBytes(16).toString('base64url');
  payloadBytes = Buffer.from(
    buildPayoutApprovalPayload({ payoutId: 'po_1', amountMinor: 500000n, currency: 'NGN', destination: 'acct_1', nonce, expiresAt: '2026-12-04T12:05:00Z' }),
  );
  store.payouts.set('po_1', { payoutId: 'po_1', userId: 'alice', status: 'pending', approvalPayload: payloadBytes, nonce, expiresAt: new Date('2026-12-04T12:05:00Z') });
});

describe('approvePayout', () => {
  it('approves and stores the exact signed payload and signature for audit', async () => {
    const r = req();
    const out = await approvePayout(store, r, NOW);
    assert.equal(out.ok, true);
    assert.equal(store.audit.length, 1);
    assert.equal(store.audit[0]!.signedPayloadBase64, r.payload);
    assert.equal(store.audit[0]!.signature, r.signature);
  });

  it('1. rejects an invalid session', async () => {
    assert.deepEqual(await approvePayout(store, req({ sessionToken: 'nope' }), NOW), { ok: false, reason: 'UNAUTHENTICATED' });
  });

  it("2. rejects another user's key and revoked keys", async () => {
    assert.deepEqual(await approvePayout(store, req({ keyId: 'bob-phone' }), NOW), { ok: false, reason: 'KEY_NOT_ALLOWED' });
    store.keys.get('alice-phone')!.status = 'revoked';
    assert.deepEqual(await approvePayout(store, req(), NOW), { ok: false, reason: 'KEY_NOT_ALLOWED' });
  });

  it("3. rejects another user's payout", async () => {
    assert.deepEqual(await approvePayout(store, req({ sessionToken: 'sess-bob', keyId: 'bob-phone' }), NOW), { ok: false, reason: 'PAYOUT_NOT_PENDING' });
  });

  it('4. rejects a validly signed but different payload (client-modified amount)', async () => {
    const forged = Buffer.from(payloadBytes.toString().replace('amount_minor:500000', 'amount_minor:900000'));
    const out = await approvePayout(store, req({ payload: forged.toString('base64'), signature: deviceSign(forged) }), NOW);
    assert.deepEqual(out, { ok: false, reason: 'PAYLOAD_MISMATCH' });
  });

  it('5. rejects expired approvals and nonce reuse', async () => {
    assert.deepEqual(await approvePayout(store, req(), new Date('2026-12-04T12:05:00Z')), { ok: false, reason: 'EXPIRED' });
    store.usedNonces.add(store.payouts.get('po_1')!.nonce);
    assert.deepEqual(await approvePayout(store, req(), NOW), { ok: false, reason: 'NONCE_REUSED' });
  });

  it('6. rejects a bad signature without burning the nonce', async () => {
    const other = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const sig = sign('sha256', payloadBytes, { key: other.privateKey, dsaEncoding: 'der' }).toString('base64');
    assert.deepEqual(await approvePayout(store, req({ signature: sig }), NOW), { ok: false, reason: 'BAD_SIGNATURE' });
    assert.equal(store.usedNonces.size, 0);
    assert.equal((await approvePayout(store, req(), NOW)).ok, true);
  });

  it('7. rejects replay, including a malleated (r, n-s) signature', async () => {
    const r1 = req();
    assert.equal((await approvePayout(store, r1, NOW)).ok, true);
    assert.equal((await approvePayout(store, r1, NOW)).ok, false);
    const { r, s } = parseEcdsaDerSignature(Buffer.from(r1.signature, 'base64'));
    const intDer = (n: bigint) => {
      let h = n.toString(16);
      if (h.length % 2) h = '0' + h;
      let b = Buffer.from(h, 'hex');
      if (b[0]! & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
      return Buffer.concat([Buffer.from([2, b.length]), b]);
    };
    const body = Buffer.concat([intDer(r), intDer(P256_N - s)]);
    const malleated = Buffer.concat([Buffer.from([0x30, body.length]), body]).toString('base64');
    const out = await approvePayout(store, req({ signature: malleated }), NOW);
    assert.equal(out.ok, false);
    assert.equal(store.audit.length, 1);
  });

  it('rejects malformed signatures (raw r||s)', async () => {
    const p1363 = sign('sha256', payloadBytes, { key: device.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64');
    assert.deepEqual(await approvePayout(store, req({ signature: p1363 }), NOW), { ok: false, reason: 'MALFORMED' });
  });

  it('only one of two concurrent approvals succeeds', async () => {
    const [a, b] = await Promise.all([approvePayout(store, req(), NOW), approvePayout(store, req(), NOW)]);
    assert.equal([a.ok, b.ok].filter(Boolean).length, 1);
    assert.equal(store.audit.length, 1);
  });
});
