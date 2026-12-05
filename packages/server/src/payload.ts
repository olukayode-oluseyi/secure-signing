/**
 * Reference payout-approval payload format. Pure (no Node APIs) so apps can
 * import `expo-secure-signer-server/payload` to DISPLAY fields parsed from the
 * exact bytes they are about to sign.
 *
 *   expo-secure-signer/payout-approval/v1\n
 *   payout_id:<id>\n
 *   amount_minor:<non-negative integer>\n
 *   currency:<ISO 4217>\n
 *   destination:<opaque id>\n
 *   nonce:<server random>\n
 *   expires_at:<RFC 3339 UTC, seconds precision, Z>
 *
 * Fixed order, `\n` separators, no trailing newline, printable ASCII values.
 * The first line is a domain-separation header so a signature for this purpose
 * can never be accepted by a different protocol.
 */
export const PAYOUT_APPROVAL_HEADER = 'expo-secure-signer/payout-approval/v1';

export type PayoutApprovalFields = {
  payoutId: string;
  /** Integer amount in minor units (e.g. kobo, cents). Never floating point. */
  amountMinor: bigint | number;
  currency: string;
  destination: string;
  nonce: string;
  /** RFC 3339 UTC with seconds precision, e.g. 2026-12-04T23:00:00Z */
  expiresAt: string;
};

export type ParsedPayoutApproval = Omit<PayoutApprovalFields, 'amountMinor'> & { amountMinor: bigint };

const KEYS = ['payout_id', 'amount_minor', 'currency', 'destination', 'nonce', 'expires_at'] as const;
const SAFE = /^[\x21-\x7e]{1,128}$/; // printable ASCII, no spaces, no control chars
const CURRENCY = /^[A-Z]{3}$/;
const AMOUNT = /^(0|[1-9][0-9]{0,30})$/;
const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

export class PayloadFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PayloadFormatError';
  }
}

function check(name: string, value: string, re: RegExp): string {
  if (!re.test(value)) throw new PayloadFormatError(`invalid ${name}`);
  return value;
}

function validTimestamp(s: string): boolean {
  if (!TIMESTAMP.test(s)) return false;
  const d = new Date(s);
  return !Number.isNaN(d.getTime()) && d.toISOString().replace('.000Z', 'Z') === s;
}

/** Server-side: build the canonical text. Encode with UTF-8 (it is ASCII) and store the bytes verbatim. */
export function buildPayoutApprovalPayload(f: PayoutApprovalFields): string {
  const amount = typeof f.amountMinor === 'bigint' ? f.amountMinor.toString() : String(f.amountMinor);
  if (typeof f.amountMinor === 'number' && !Number.isSafeInteger(f.amountMinor)) {
    throw new PayloadFormatError('amountMinor must be a safe integer or bigint');
  }
  if (!validTimestamp(f.expiresAt)) throw new PayloadFormatError('invalid expires_at');
  const values = [
    check('payout_id', f.payoutId, SAFE),
    check('amount_minor', amount, AMOUNT),
    check('currency', f.currency, CURRENCY),
    check('destination', f.destination, SAFE),
    check('nonce', f.nonce, SAFE),
    f.expiresAt,
  ];
  return [PAYOUT_APPROVAL_HEADER, ...KEYS.map((k, i) => `${k}:${values[i]}`)].join('\n');
}

/** Parse strictly; anything not produced by buildPayoutApprovalPayload is rejected. */
export function parsePayoutApprovalPayload(text: string): ParsedPayoutApproval {
  const lines = text.split('\n');
  if (lines.length !== KEYS.length + 1 || lines[0] !== PAYOUT_APPROVAL_HEADER) {
    throw new PayloadFormatError('not a payout-approval/v1 payload');
  }
  const values: string[] = [];
  KEYS.forEach((k, i) => {
    const line = lines[i + 1]!;
    const prefix = `${k}:`;
    if (!line.startsWith(prefix)) throw new PayloadFormatError(`expected ${k}`);
    values.push(line.slice(prefix.length));
  });
  const [payoutId, amount, currency, destination, nonce, expiresAt] = values as [string, string, string, string, string, string];
  const parsed: ParsedPayoutApproval = {
    payoutId: check('payout_id', payoutId, SAFE),
    amountMinor: BigInt(check('amount_minor', amount, AMOUNT)),
    currency: check('currency', currency, CURRENCY),
    destination: check('destination', destination, SAFE),
    nonce: check('nonce', nonce, SAFE),
    expiresAt,
  };
  if (!validTimestamp(expiresAt)) throw new PayloadFormatError('invalid expires_at');
  // Round-trip guarantees a single canonical encoding.
  if (buildPayoutApprovalPayload(parsed) !== text) throw new PayloadFormatError('payload is not canonical');
  return parsed;
}
