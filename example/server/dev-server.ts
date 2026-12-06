/**
 * DEVELOPMENT-ONLY reference server for the example app. In-memory, no real auth.
 * Shows the enrollment and approval protocol end to end.
 *
 *   node server/dev-server.ts            (Node 22.6+; listens on :8787)
 *   EXPO_PUBLIC_SERVER_URL=http://<your-LAN-IP>:8787 npx expo run:ios
 */
import { randomBytes } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';

import { approveRequest, type ApprovalAuditRecord, type ApprovalStore, type DeviceKey, type PendingApproval } from '../../packages/server/src/approval.ts';
import { verifyAndroidKeyAttestation } from '../../packages/server/src/attestation.ts';
import { buildApprovalPayload } from '../../packages/server/src/payload.ts';
import { parsePublicKey } from '../../packages/server/src/verify.ts';

const DEMO_USER = 'demo-user';
const DEMO_SESSION = 'demo-session'; // A real server uses its normal session auth.
const GOOGLE_ROOTS_PEM: string[] = []; // Fill from https://developer.android.com/privacy-and-security/security-key-attestation

class MemoryStore implements ApprovalStore {
  keys = new Map<string, DeviceKey>();
  pending = new Map<string, PendingApproval>();
  nonces = new Set<string>();
  enrollChallenges = new Map<string, string>();
  audit: ApprovalAuditRecord[] = [];
  async getSessionUserId(t: string) { return t === DEMO_SESSION ? DEMO_USER : null; }
  async getDeviceKey(k: string) { return this.keys.get(k) ?? null; }
  async getPendingApproval(p: string) { return this.pending.get(p) ?? null; }
  async consumeNonce(n: string) { if (this.nonces.has(n)) return false; this.nonces.add(n); return true; }
  async markApproved(id: string, rec: ApprovalAuditRecord) {
    const p = this.pending.get(id);
    if (!p || p.status !== 'pending') return false;
    p.status = 'approved';
    this.audit.push(rec);
    return true;
  }
}
const store = new MemoryStore();

async function body(req: IncomingMessage): Promise<Record<string, unknown>> {
  let data = '';
  for await (const chunk of req) {
    data += chunk;
    if (data.length > 64 * 1024) throw new Error('body too large');
  }
  return data ? JSON.parse(data) : {};
}

function send(res: ServerResponse, status: number, json: unknown) {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(json));
}

createServer(async (req, res) => {
  try {
    if (req.headers.authorization !== `Bearer ${DEMO_SESSION}`) return send(res, 401, { error: 'UNAUTHENTICATED' });
    const b = await body(req);
    const url = req.url ?? '';

    if (req.method === 'POST' && url === '/enroll/challenge') {
      const challenge = randomBytes(32).toString('base64url');
      store.enrollChallenges.set(String(b.keyId), challenge);
      return send(res, 200, { challenge });
    }

    if (req.method === 'POST' && url === '/enroll') {
      const keyId = String(b.keyId);
      const publicKey = String(b.publicKey);
      const challenge = store.enrollChallenges.get(keyId);
      store.enrollChallenges.delete(keyId);
      if (!challenge) return send(res, 400, { error: 'NO_CHALLENGE' });
      parsePublicKey(publicKey); // P-256 SPKI only
      const chain = (b.attestation as { certificateChain?: string[] } | null)?.certificateChain;
      if (b.platform === 'android') {
        if (!chain) return send(res, 400, { error: 'ATTESTATION_REQUIRED' });
        if (GOOGLE_ROOTS_PEM.length > 0) {
          await verifyAndroidKeyAttestation({ certificateChain: chain, challenge, expectedPublicKey: publicKey, trustedRootsPem: GOOGLE_ROOTS_PEM });
        } else {
          console.warn('[dev] Google attestation roots not configured; attestation NOT verified');
        }
      }
      // A real server requires step-up auth here (password + OTP, existing device approval, ...).
      store.keys.set(keyId, { keyId, userId: DEMO_USER, deviceId: String(b.deviceId ?? keyId), publicKey, status: 'active' });
      return send(res, 200, { ok: true });
    }

    if (req.method === 'POST' && url === '/approvals') {
      const requestId = `req_${randomBytes(6).toString('hex')}`;
      const nonce = randomBytes(16).toString('base64url');
      const expiresAt = new Date(Date.now() + 5 * 60_000);
      expiresAt.setMilliseconds(0);
      const text = buildApprovalPayload({
        requestId,
        action: 'approve-login',
        summary: 'Sign in on a new device',
        nonce,
        expiresAt: expiresAt.toISOString().replace('.000Z', 'Z'),
      });
      store.pending.set(requestId, { requestId, userId: DEMO_USER, status: 'pending', approvalPayload: Buffer.from(text, 'utf8'), nonce, expiresAt });
      return send(res, 200, { requestId, payload: text });
    }

    const m = /^\/approvals\/([\w-]+)\/approve$/.exec(url);
    if (req.method === 'POST' && m) {
      const outcome = await approveRequest(store, {
        sessionToken: DEMO_SESSION,
        requestId: m[1]!,
        keyId: String(b.keyId),
        payload: String(b.payload),
        signature: String(b.signature),
      });
      return send(res, outcome.ok ? 200 : 400, outcome.ok ? { ok: true } : outcome);
    }

    send(res, 404, { error: 'NOT_FOUND' });
  } catch (e) {
    send(res, 400, { error: 'BAD_REQUEST', message: e instanceof Error ? e.message : String(e) });
  }
}).listen(8787, () => console.log('dev server on :8787 (development only)'));
