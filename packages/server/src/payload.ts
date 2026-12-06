/**
 * Reference approval payload format, for any action a user confirms with a
 * signature (a sign-in from a new device, an email change, deleting data, a
 * release to production...). Pure (no Node APIs) so apps can import
 * `@secure-signing/server/payload` to DISPLAY fields parsed from the exact
 * bytes they are about to sign.
 *
 *   secure-signing/approval/v1\n
 *   request_id:<id>\n
 *   action:<lowercase token, e.g. change-email>\n
 *   summary:<text shown to the user>\n
 *   nonce:<server random>\n
 *   expires_at:<RFC 3339 UTC, seconds precision, Z>
 *
 * Fixed order, `\n` separators, no trailing newline, UTF-8. The first line is
 * a domain-separation header so a signature for this purpose can never be
 * accepted by a different protocol, and `action` separates one kind of
 * approval from another.
 */
export const APPROVAL_HEADER = 'secure-signing/approval/v1';

export type ApprovalFields = {
  requestId: string;
  /** What is being approved, as a stable lowercase token, e.g. `change-email`. */
  action: string;
  /**
   * One line of text the app shows the user, e.g. "Change your email to a@example.com".
   * Unicode NFC, 1–200 characters, no leading or trailing spaces, no control,
   * format (including bidi overrides and zero-width) or line-separator characters.
   */
  summary: string;
  nonce: string;
  /** RFC 3339 UTC with seconds precision, e.g. 2026-12-04T23:00:00Z */
  expiresAt: string;
};

const KEYS = ['request_id', 'action', 'summary', 'nonce', 'expires_at'] as const;
const SAFE = /^[\x21-\x7e]{1,128}$/; // printable ASCII, no spaces, no control chars
const ACTION = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const SUMMARY_CHARS = /^[^\p{Cc}\p{Cf}\p{Co}\p{Cs}\p{Zl}\p{Zp}]+$/u;
const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

export class PayloadFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PayloadFormatError';
  }
}

function check(name: string, value: string, re: RegExp): string {
  if (typeof value !== 'string' || !re.test(value)) throw new PayloadFormatError(`invalid ${name}`);
  return value;
}

function checkSummary(s: string): string {
  if (
    typeof s !== 'string' ||
    !SUMMARY_CHARS.test(s) ||
    [...s].length > 200 ||
    s.trim() !== s ||
    s.normalize('NFC') !== s
  ) {
    throw new PayloadFormatError('invalid summary');
  }
  return s;
}

function validTimestamp(s: string): boolean {
  if (typeof s !== 'string' || !TIMESTAMP.test(s)) return false;
  const d = new Date(s);
  return !Number.isNaN(d.getTime()) && d.toISOString().replace('.000Z', 'Z') === s;
}

/** Server-side: build the canonical text. Encode with UTF-8 and store the bytes verbatim. */
export function buildApprovalPayload(f: ApprovalFields): string {
  if (!validTimestamp(f.expiresAt)) throw new PayloadFormatError('invalid expires_at');
  const values = [
    check('request_id', f.requestId, SAFE),
    check('action', f.action, ACTION),
    checkSummary(f.summary),
    check('nonce', f.nonce, SAFE),
    f.expiresAt,
  ];
  return [APPROVAL_HEADER, ...KEYS.map((k, i) => `${k}:${values[i]}`)].join('\n');
}

/** Parse strictly; anything not produced by buildApprovalPayload is rejected. */
export function parseApprovalPayload(text: string): ApprovalFields {
  const lines = text.split('\n');
  if (lines.length !== KEYS.length + 1 || lines[0] !== APPROVAL_HEADER) {
    throw new PayloadFormatError('not an approval/v1 payload');
  }
  const values: string[] = [];
  KEYS.forEach((k, i) => {
    const line = lines[i + 1]!;
    const prefix = `${k}:`;
    if (!line.startsWith(prefix)) throw new PayloadFormatError(`expected ${k}`);
    values.push(line.slice(prefix.length));
  });
  const [requestId, action, summary, nonce, expiresAt] = values as [string, string, string, string, string];
  const parsed: ApprovalFields = { requestId, action, summary, nonce, expiresAt };
  // Round-trip validates every field and guarantees a single canonical encoding.
  if (buildApprovalPayload(parsed) !== text) throw new PayloadFormatError('payload is not canonical');
  return parsed;
}
