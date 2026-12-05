/**
 * Minimal strict DER reader (definite lengths, minimal length encoding, no
 * trailing data). Parsing only — no cryptography is implemented here.
 */
export type Tlv = {
  /** Tag class: 0 universal, 1 application, 2 context-specific, 3 private. */
  cls: number;
  constructed: boolean;
  /** Tag number (supports high-tag-number form, e.g. Android attestation tags 503, 704). */
  tag: number;
  /** Content bytes. */
  value: Uint8Array;
  /** Full encoding including header. */
  raw: Uint8Array;
};

export class DerError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DerError';
  }
}

export function readTlv(buf: Uint8Array, offset = 0): { tlv: Tlv; next: number } {
  let i = offset;
  if (i >= buf.length) throw new DerError('unexpected end of data');
  const first = buf[i++]!;
  const cls = first >> 6;
  const constructed = (first & 0x20) !== 0;
  let tag = first & 0x1f;
  if (tag === 0x1f) {
    tag = 0;
    let b: number;
    let count = 0;
    do {
      if (i >= buf.length) throw new DerError('truncated tag');
      b = buf[i++]!;
      if (count === 0 && b === 0x80) throw new DerError('non-minimal tag');
      tag = tag * 128 + (b & 0x7f);
      if (++count > 4) throw new DerError('tag too large');
    } while (b & 0x80);
    if (tag < 0x1f) throw new DerError('non-minimal tag');
  }
  if (i >= buf.length) throw new DerError('truncated length');
  let len = buf[i++]!;
  if (len === 0x80) throw new DerError('indefinite length is not DER');
  if (len > 0x80) {
    const n = len & 0x7f;
    if (n > 4) throw new DerError('length too large');
    if (i + n > buf.length) throw new DerError('truncated length');
    if (buf[i] === 0) throw new DerError('non-minimal length');
    len = 0;
    for (let k = 0; k < n; k++) len = len * 256 + buf[i++]!;
    if (len < 0x80) throw new DerError('non-minimal length');
  }
  if (i + len > buf.length) throw new DerError('truncated value');
  return {
    tlv: { cls, constructed, tag, value: buf.subarray(i, i + len), raw: buf.subarray(offset, i + len) },
    next: i + len,
  };
}

/** Parse exactly one TLV that spans the whole buffer. */
export function readSingle(buf: Uint8Array): Tlv {
  const { tlv, next } = readTlv(buf, 0);
  if (next !== buf.length) throw new DerError('trailing data');
  return tlv;
}

export function readChildren(parent: Tlv): Tlv[] {
  if (!parent.constructed) throw new DerError('expected constructed type');
  const out: Tlv[] = [];
  let i = 0;
  while (i < parent.value.length) {
    const { tlv, next } = readTlv(parent.value, i);
    out.push(tlv);
    i = next;
  }
  return out;
}

export function expect(t: Tlv | undefined, cls: number, tag: number, what: string): Tlv {
  if (!t || t.cls !== cls || t.tag !== tag) throw new DerError(`expected ${what}`);
  return t;
}

/** Strict DER INTEGER → bigint. Rejects non-minimal encodings. */
export function readInteger(t: Tlv | undefined, allowNegative = false): bigint {
  const v = expect(t, 0, 0x02, 'INTEGER').value;
  if (v.length === 0) throw new DerError('empty INTEGER');
  if (v.length > 1 && ((v[0] === 0x00 && (v[1]! & 0x80) === 0) || (v[0] === 0xff && (v[1]! & 0x80) !== 0))) {
    throw new DerError('non-minimal INTEGER');
  }
  const negative = (v[0]! & 0x80) !== 0;
  if (negative && !allowNegative) throw new DerError('negative INTEGER');
  let n = 0n;
  for (const b of v) n = (n << 8n) | BigInt(b);
  if (negative) n -= 1n << BigInt(v.length * 8);
  return n;
}

export function readEnumerated(t: Tlv | undefined): number {
  const v = expect(t, 0, 0x0a, 'ENUMERATED').value;
  let n = 0;
  for (const b of v) n = n * 256 + b;
  return n;
}

export function oidToString(t: Tlv): string {
  const v = expect(t, 0, 0x06, 'OBJECT IDENTIFIER').value;
  const parts: number[] = [];
  let acc = 0;
  for (const b of v) {
    acc = acc * 128 + (b & 0x7f);
    if (!(b & 0x80)) {
      parts.push(acc);
      acc = 0;
    }
  }
  const first = parts.shift() ?? 0;
  const a = first < 80 ? Math.floor(first / 40) : 2;
  return [a, first - a * 40, ...parts].join('.');
}
