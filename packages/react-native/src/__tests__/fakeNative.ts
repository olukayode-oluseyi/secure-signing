import { createPublicKey, generateKeyPairSync, KeyObject, sign } from 'crypto';

import type { NativeKeyInfo, NativeSecureSigner } from '../types';

type Outcome = { code: string; message: string } | null;

/**
 * In-memory stand-in for the native module, implementing the same contract
 * (base64 across the bridge, stable error codes). It lets us test the JS layer;
 * it is NOT a substitute for the native/device test tiers.
 */
export class FakeNative implements NativeSecureSigner {
  keys = new Map<string, { priv: KeyObject; spki: string; policy: string }>();
  calls: Array<{ fn: string; args: unknown }> = [];
  /** Next sign() outcome: null = user authenticates successfully. */
  nextAuth: Outcome = null;
  /** When set, sign() waits for this promise (simulates prompt on screen). */
  gate: Promise<void> | null = null;
  extraFields: Record<string, unknown> = {};

  async isAvailable() { return true; }
  async getCapabilities() {
    return {
      platform: 'android', secureEnclaveAvailable: false, strongBoxAvailable: true,
      biometricAuthenticationAvailable: true, biometricAuthenticationEnrolled: true, deviceSecure: true,
    };
  }
  private info(keyId: string): NativeKeyInfo {
    const k = this.keys.get(keyId)!;
    return { keyId, publicKey: k.spki, authPolicy: k.policy, hardwareBacked: true, securityLevel: 'strongbox', attestationChain: null, ...this.extraFields } as NativeKeyInfo;
  }
  async createKey(o: Parameters<NativeSecureSigner['createKey']>[0]) {
    this.calls.push({ fn: 'createKey', args: o });
    if (this.keys.has(o.keyId)) throw { code: 'KEY_ALREADY_EXISTS', message: 'exists' };
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    this.keys.set(o.keyId, { priv: privateKey, spki: publicKey.export({ format: 'der', type: 'spki' }).toString('base64'), policy: o.authPolicy });
    return this.info(o.keyId);
  }
  async getKeyInfo(keyId: string) { return this.keys.has(keyId) ? this.info(keyId) : null; }
  async hasKey(keyId: string) { return this.keys.has(keyId); }
  async deleteKey(keyId: string) { this.keys.delete(keyId); }
  async sign(o: Parameters<NativeSecureSigner['sign']>[0]) {
    this.calls.push({ fn: 'sign', args: o });
    if (this.gate) await this.gate;
    const k = this.keys.get(o.keyId);
    if (!k) throw { code: 'KEY_NOT_FOUND', message: 'no key' };
    if (this.nextAuth) { const e = this.nextAuth; this.nextAuth = null; throw e; }
    const bytes = Buffer.from(o.payload, 'base64');
    return { signature: sign('sha256', bytes, { key: k.priv, dsaEncoding: 'der' }).toString('base64') };
  }
  publicKeyObject(keyId: string) {
    return createPublicKey({ key: Buffer.from(this.keys.get(keyId)!.spki, 'base64'), format: 'der', type: 'spki' });
  }
}
