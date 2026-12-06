import { timingSafeEqual } from 'node:crypto';

import { decodeBase64Strict, VerificationError, verifySignature } from './verify.ts';

/**
 * Reference approval flow for any action the user confirms with a signature. Storage is abstracted so this can sit on any
 * database; implementations MUST make `consumeNonce` and `markApproved`
 * atomic (e.g. conditional UPDATE ... WHERE status = 'pending').
 */
export type DeviceKey = {
  keyId: string;
  userId: string;
  deviceId: string;
  publicKey: string; // spki-der-base64
  status: 'active' | 'revoked';
};

export type PendingApproval = {
  requestId: string;
  userId: string;
  status: 'pending' | 'approved' | 'rejected' | 'expired';
  /** Exact bytes the server issued for approval. */
  approvalPayload: Uint8Array;
  nonce: string;
  expiresAt: Date;
};

export interface ApprovalStore {
  getSessionUserId(sessionToken: string): Promise<string | null>;
  getDeviceKey(keyId: string): Promise<DeviceKey | null>;
  getPendingApproval(requestId: string): Promise<PendingApproval | null>;
  /** Atomically mark the nonce used. Returns false if it was already used. */
  consumeNonce(nonce: string): Promise<boolean>;
  /** Atomically move pending → approved. Returns false if it was not pending. */
  markApproved(requestId: string, audit: ApprovalAuditRecord): Promise<boolean>;
}

export type ApprovalAuditRecord = {
  requestId: string;
  userId: string;
  keyId: string;
  deviceId: string;
  signedPayloadBase64: string;
  signature: string;
  algorithm: 'ECDSA-P256-SHA256';
  verifiedAt: Date;
};

export type ApprovalRequest = {
  sessionToken: string;
  requestId: string;
  keyId: string;
  /** base64 of the payload bytes the device signed. */
  payload: string;
  signature: string;
};

export type ApprovalOutcome =
  | { ok: true; audit: ApprovalAuditRecord }
  | {
      ok: false;
      reason:
        | 'UNAUTHENTICATED'
        | 'KEY_NOT_ALLOWED'
        | 'REQUEST_NOT_PENDING'
        | 'PAYLOAD_MISMATCH'
        | 'EXPIRED'
        | 'NONCE_REUSED'
        | 'BAD_SIGNATURE'
        | 'ALREADY_APPROVED'
        | 'MALFORMED';
    };

/**
 * Order matters: cheap authorization checks first, the nonce is consumed only
 * after the signature verifies (so garbage requests cannot burn a valid nonce),
 * and the final state transition is a single atomic conditional update.
 */
export async function approveRequest(store: ApprovalStore, req: ApprovalRequest, now = new Date()): Promise<ApprovalOutcome> {
  // 1. Session
  const userId = await store.getSessionUserId(req.sessionToken);
  if (!userId) return { ok: false, reason: 'UNAUTHENTICATED' };

  // 2. Key belongs to this user and an active device
  const key = await store.getDeviceKey(req.keyId);
  if (!key || key.userId !== userId || key.status !== 'active') return { ok: false, reason: 'KEY_NOT_ALLOWED' };

  // 3. The approval request exists, belongs to the user, and is pending
  const pending = await store.getPendingApproval(req.requestId);
  if (!pending || pending.userId !== userId || pending.status !== 'pending') return { ok: false, reason: 'REQUEST_NOT_PENDING' };

  // 4. Signed bytes are exactly the server-created bytes (never re-serialize client fields)
  let submitted: Buffer;
  try {
    submitted = decodeBase64Strict(req.payload, 'payload');
  } catch {
    return { ok: false, reason: 'MALFORMED' };
  }
  const expected = Buffer.from(pending.approvalPayload);
  if (submitted.length !== expected.length || !timingSafeEqual(submitted, expected)) {
    return { ok: false, reason: 'PAYLOAD_MISMATCH' };
  }

  // 5a. Expiry
  if (now >= pending.expiresAt) return { ok: false, reason: 'EXPIRED' };

  // 6. Signature against the stored public key (strict DER, P-256 only)
  let valid: boolean;
  try {
    valid = verifySignature({ publicKey: key.publicKey, payload: expected, signature: req.signature });
  } catch (e) {
    if (e instanceof VerificationError) return { ok: false, reason: 'MALFORMED' };
    throw e;
  }
  if (!valid) return { ok: false, reason: 'BAD_SIGNATURE' };

  // 5b. Single-use nonce (consumed only for a valid signature)
  if (!(await store.consumeNonce(pending.nonce))) return { ok: false, reason: 'NONCE_REUSED' };

  // 7. Not already approved — atomic transition, with the audit record stored in the same transaction
  const audit: ApprovalAuditRecord = {
    requestId: pending.requestId,
    userId,
    keyId: key.keyId,
    deviceId: key.deviceId,
    signedPayloadBase64: req.payload,
    signature: req.signature,
    algorithm: 'ECDSA-P256-SHA256',
    verifiedAt: now,
  };
  if (!(await store.markApproved(pending.requestId, audit))) return { ok: false, reason: 'ALREADY_APPROVED' };
  return { ok: true, audit };
}
