import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { buildPayoutApprovalPayload, parsePayoutApprovalPayload, PayloadFormatError } from '../src/payload.ts';

const fields = {
  payoutId: 'po_123',
  amountMinor: 12500000n,
  currency: 'NGN',
  destination: 'acct_9f2c',
  nonce: 'n_abc',
  expiresAt: '2030-01-01T00:00:00Z',
};

describe('payout approval payload', () => {
  it('builds the documented canonical text', () => {
    assert.equal(
      buildPayoutApprovalPayload(fields),
      'expo-secure-signer/payout-approval/v1\npayout_id:po_123\namount_minor:12500000\ncurrency:NGN\ndestination:acct_9f2c\nnonce:n_abc\nexpires_at:2030-01-01T00:00:00Z',
    );
  });

  it('round-trips', () => {
    assert.deepEqual(parsePayoutApprovalPayload(buildPayoutApprovalPayload(fields)), fields);
  });

  it('rejects injection of extra lines', () => {
    assert.throws(() => buildPayoutApprovalPayload({ ...fields, destination: 'a\namount_minor:1' }), PayloadFormatError);
  });

  it('rejects floats, negatives and leading zeros', () => {
    assert.throws(() => buildPayoutApprovalPayload({ ...fields, amountMinor: 1.5 }), PayloadFormatError);
    assert.throws(() => buildPayoutApprovalPayload({ ...fields, amountMinor: -1 }), PayloadFormatError);
    assert.throws(() => parsePayoutApprovalPayload(buildPayoutApprovalPayload(fields).replace('12500000', '012500000')), PayloadFormatError);
  });

  it('rejects non-canonical variations', () => {
    const text = buildPayoutApprovalPayload(fields);
    for (const bad of [text + '\n', text.replace(/\n/g, '\r\n'), text.replace('v1', 'v2'), text.replace('currency:NGN', 'currency:ngn')]) {
      assert.throws(() => parsePayoutApprovalPayload(bad), PayloadFormatError);
    }
  });

  it('rejects impossible timestamps', () => {
    assert.throws(() => buildPayoutApprovalPayload({ ...fields, expiresAt: '2030-02-30T00:00:00Z' }), PayloadFormatError);
    assert.throws(() => buildPayoutApprovalPayload({ ...fields, expiresAt: '2030-01-01T00:00:00.000Z' }), PayloadFormatError);
  });
});
