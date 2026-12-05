/**
 * Generates a FAKE Android key attestation chain for tests (test root → intermediate → leaf
 * carrying a KeyDescription extension). Only certificates are written to the fixture;
 * the throwaway private keys live in a temp dir that is deleted at the end.
 *
 * Usage: node scripts/make-attestation-fixture.ts   (requires OpenSSL 3+ on PATH)
 */
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const dir = mkdtempSync(join(tmpdir(), 'ess-fixture-'));
const ossl = (...args: string[]) => execFileSync('openssl', args, { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] });

// --- tiny DER encoder (fixture generation only) ---
const len = (n: number) => (n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff]);
const tlv = (tag: number[], body: number[]) => [...tag, ...len(body.length), ...body];
const int = (n: number) => {
  const b: number[] = [];
  do { b.unshift(n & 0xff); n = Math.floor(n / 256); } while (n > 0);
  if (b[0]! & 0x80) b.unshift(0);
  return tlv([0x02], b);
};
const enumerated = (n: number) => tlv([0x0a], [n]);
const octets = (b: number[]) => tlv([0x04], b);
const seq = (...items: number[][]) => tlv([0x30], items.flat());
const set = (...items: number[][]) => tlv([0x31], items.flat());
const bool = (v: boolean) => tlv([0x01], [v ? 0xff : 0x00]);
const nul = () => [0x05, 0x00];
const ctx = (n: number, body: number[]) => {
  if (n < 31) return tlv([0xa0 | n], body);
  const t: number[] = [];
  let x = n;
  t.unshift(x & 0x7f);
  x >>= 7;
  while (x > 0) { t.unshift(0x80 | (x & 0x7f)); x >>= 7; }
  return tlv([0xbf, ...t], body);
};

type Variant = {
  level: number;
  purposes?: number[];
  noAuth?: boolean;
  userAuthType?: number | null;
  authTimeout?: number;
  deviceLocked?: boolean;
  bootState?: number;
};

const CHALLENGE = 'fixture-challenge-0001';

function keyDescription(v: Variant): number[] {
  const hw: number[][] = [
    ctx(1, set(...(v.purposes ?? [2]).map(int))),
    ctx(2, int(3)),
    ctx(3, int(256)),
    ctx(5, set(int(4))),
    ctx(10, int(1)),
  ];
  if (v.noAuth) hw.push(ctx(503, nul()));
  if (v.userAuthType !== null) hw.push(ctx(504, int(v.userAuthType ?? 2)));
  if (v.authTimeout !== undefined) hw.push(ctx(505, int(v.authTimeout)));
  hw.push(ctx(704, seq(octets(new Array(32).fill(7)), bool(v.deviceLocked ?? true), enumerated(v.bootState ?? 0), octets(new Array(32).fill(9)))));
  return seq(
    int(200),
    enumerated(v.level),
    int(200),
    enumerated(v.level),
    octets([...Buffer.from(CHALLENGE)]),
    octets([]),
    seq(),
    seq(...hw),
  );
}

const hex = (b: number[]) => Buffer.from(b).toString('hex').toUpperCase();
const b64der = (pemFile: string) => ossl('x509', '-in', pemFile, '-outform', 'DER').toString('base64');

try {
  ossl('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'root.key');
  ossl('req', '-x509', '-new', '-key', 'root.key', '-subj', '/CN=expo-secure-signer TEST ROOT (not Google)', '-days', '7300',
    '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign', '-out', 'root.pem');
  ossl('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'int.key');
  ossl('req', '-new', '-key', 'int.key', '-subj', '/CN=TEST Intermediate', '-out', 'int.csr');
  writeFileSync(join(dir, 'int.ext'), 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n');
  ossl('x509', '-req', '-in', 'int.csr', '-CA', 'root.pem', '-CAkey', 'root.key', '-CAcreateserial', '-days', '7000', '-extfile', 'int.ext', '-out', 'int.pem');

  const variants: Record<string, Variant> = {
    tee: { level: 1 },
    strongbox: { level: 2 },
    software: { level: 0 },
    noAuthRequired: { level: 1, noAuth: true, userAuthType: null },
    passwordOnly: { level: 1, userAuthType: 1 },
    authWindow: { level: 1, authTimeout: 300 },
    extraPurpose: { level: 1, purposes: [2, 3] },
    unlockedBootloader: { level: 1, deviceLocked: false, bootState: 2 },
  };

  const cases: Record<string, { certificateChain: string[]; publicKey: string }> = {};
  for (const [name, v] of Object.entries(variants)) {
    ossl('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', `${name}.key`);
    ossl('req', '-new', '-key', `${name}.key`, '-subj', '/CN=Android Keystore Key', '-out', `${name}.csr`);
    writeFileSync(join(dir, `${name}.ext`), `1.3.6.1.4.1.11129.2.1.17=DER:${hex(keyDescription(v))}\n`);
    ossl('x509', '-req', '-in', `${name}.csr`, '-CA', 'int.pem', '-CAkey', 'int.key', '-CAcreateserial', '-days', '3650', '-extfile', `${name}.ext`, '-out', `${name}.pem`);
    const spki = ossl('pkey', '-in', `${name}.key`, '-pubout', '-outform', 'DER').toString('base64');
    cases[name] = { certificateChain: [b64der(`${name}.pem`), b64der('int.pem'), b64der('root.pem')], publicKey: spki };
  }

  const fixture = {
    _comment: 'FAKE attestation chains for tests. The root is NOT a Google root. No private keys are stored.',
    challenge: CHALLENGE,
    trustedRootsPem: [readFileSync(join(dir, 'root.pem'), 'utf8')],
    cases,
  };
  writeFileSync(new URL('../test/fixtures/android-attestation.json', import.meta.url), JSON.stringify(fixture, null, 2) + '\n');
  console.log('wrote test/fixtures/android-attestation.json');
} finally {
  rmSync(dir, { recursive: true, force: true });
}
