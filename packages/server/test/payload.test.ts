import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { buildApprovalPayload, parseApprovalPayload, PayloadFormatError } from '../src/payload.ts';

const fields = {
  requestId: 'req_123',
  action: 'change-email',
  summary: 'Change your email to adé@example.com',
  nonce: 'n_abc',
  expiresAt: '2030-01-01T00:00:00Z',
};

describe('approval payload', () => {
  it('builds the documented canonical text', () => {
    assert.equal(
      buildApprovalPayload(fields),
      'secure-signing/approval/v1\nrequest_id:req_123\naction:change-email\nsummary:Change your email to adé@example.com\nnonce:n_abc\nexpires_at:2030-01-01T00:00:00Z',
    );
  });

  it('round-trips', () => {
    assert.deepEqual(parseApprovalPayload(buildApprovalPayload(fields)), fields);
  });

  it('rejects injection of extra lines', () => {
    assert.throws(() => buildApprovalPayload({ ...fields, summary: 'ok\naction:delete-account' }), PayloadFormatError);
    assert.throws(() => buildApprovalPayload({ ...fields, summary: 'ok\r' }), PayloadFormatError);
    assert.throws(() => buildApprovalPayload({ ...fields, summary: 'ok x' }), PayloadFormatError);
  });

  it('rejects summaries that could display differently from what is signed', () => {
    for (const summary of [
      '',
      ' leading space',
      'trailing space ',
      'bidi ‮override',
      'zero​width',
      'é', // not NFC
      'x'.repeat(201),
    ]) {
      assert.throws(() => buildApprovalPayload({ ...fields, summary }), PayloadFormatError, JSON.stringify(summary));
    }
    assert.doesNotThrow(() => buildApprovalPayload({ ...fields, summary: '🚀'.repeat(200) }));
  });

  it('rejects bad actions', () => {
    for (const action of ['', 'Change-Email', 'change email', '-x', 'a'.repeat(65)]) {
      assert.throws(() => buildApprovalPayload({ ...fields, action }), PayloadFormatError, action);
    }
  });

  it('rejects non-canonical variations', () => {
    const text = buildApprovalPayload(fields);
    for (const bad of [text + '\n', text.replace(/\n/g, '\r\n'), text.replace('v1', 'v2'), text.replace('action:change-email', 'action:Change-email')]) {
      assert.throws(() => parseApprovalPayload(bad), PayloadFormatError);
    }
  });

  it('rejects impossible timestamps', () => {
    assert.throws(() => buildApprovalPayload({ ...fields, expiresAt: '2030-02-30T00:00:00Z' }), PayloadFormatError);
    assert.throws(() => buildApprovalPayload({ ...fields, expiresAt: '2030-01-01T00:00:00.000Z' }), PayloadFormatError);
  });
});
