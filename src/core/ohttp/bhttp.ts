/**
 * Binary HTTP messages (RFC 9292). Encodes the known-length form, padded;
 * decodes both the known-length and indeterminate-length forms (other OHTTP
 * clients and gateways use the latter).
 */
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';

export interface BinaryRequest {
  method: string;
  scheme: string;
  authority: string;
  path: string;
  /** Lower-case names. */
  headers: [string, string][];
  body: Uint8Array;
}
export interface BinaryResponse {
  status: number;
  headers: [string, string][];
  body: Uint8Array;
}

// ---- QUIC variable-length integers (RFC 9000 §16) ----------------------------

export function varint(n: number): Uint8Array {
  if (!Number.isSafeInteger(n) || n < 0) throw new Error('bad varint');
  if (n < 64) return new Uint8Array([n]);
  if (n < 16384) return new Uint8Array([0x40 | (n >> 8), n & 0xff]);
  if (n < 2 ** 30) return new Uint8Array([0x80 | (n >>> 24), (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
  throw new Error('message too large');
}

class Reader {
  i = 0;
  constructor(private b: Uint8Array) {}
  get done() {
    return this.i >= this.b.length;
  }
  varint(): number {
    if (this.done) throw new Error('truncated');
    const first = this.b[this.i];
    const len = 1 << (first >> 6);
    if (this.i + len > this.b.length) throw new Error('truncated');
    let v = first & 0x3f;
    for (let k = 1; k < len; k++) v = v * 256 + this.b[this.i + k];
    this.i += len;
    return v;
  }
  bytes(n: number): Uint8Array {
    if (this.i + n > this.b.length) throw new Error('truncated');
    const out = this.b.subarray(this.i, this.i + n);
    this.i += n;
    return out;
  }
  lengthPrefixed() {
    return this.bytes(this.varint());
  }
  /** Everything left must be zero padding. */
  padding() {
    for (; this.i < this.b.length; this.i++) if (this.b[this.i] !== 0) throw new Error('non-zero padding');
  }
}

const text = (b: Uint8Array) => new TextDecoder().decode(b);
const lp = (b: Uint8Array) => concatBytes(varint(b.length), b);
const lps = (s: string) => lp(utf8ToBytes(s));

function fieldSection(fields: [string, string][]): Uint8Array {
  const lines = concatBytes(...fields.map(([n, v]) => concatBytes(lps(n.toLowerCase()), lps(v))));
  return lp(lines);
}
function readFields(r: Reader, indeterminate: boolean): [string, string][] {
  if (r.done) return [];
  const out: [string, string][] = [];
  if (indeterminate) {
    // Field lines until a zero-length name.
    for (let n = r.varint(); n !== 0; n = r.done ? 0 : r.varint()) out.push([text(r.bytes(n)), text(r.lengthPrefixed())]);
    return out;
  }
  const section = new Reader(r.lengthPrefixed());
  while (!section.done) out.push([text(section.lengthPrefixed()), text(section.lengthPrefixed())]);
  return out;
}
function readContent(r: Reader, indeterminate: boolean): Uint8Array {
  if (r.done) return new Uint8Array(0);
  if (!indeterminate) return r.lengthPrefixed();
  // Chunks until a zero-length chunk.
  const chunks: Uint8Array[] = [];
  for (let n = r.varint(); n !== 0; n = r.done ? 0 : r.varint()) chunks.push(r.bytes(n));
  return concatBytes(...chunks);
}

/**
 * Pad with zeros to the next size bucket, so the relay and gateway see only a
 * coarse size: at least 1 KiB, then powers of two.
 */
export function padTo(len: number): number {
  let size = 1024;
  while (size < len) size *= 2;
  return size;
}
const pad = (b: Uint8Array) => concatBytes(b, new Uint8Array(padTo(b.length) - b.length));

export function encodeRequest(req: BinaryRequest, padded = true): Uint8Array {
  const out = concatBytes(
    varint(0),
    lps(req.method),
    lps(req.scheme),
    lps(req.authority),
    lps(req.path),
    fieldSection(req.headers),
    lp(req.body),
    fieldSection([]),
  );
  return padded ? pad(out) : out;
}

export function decodeRequest(b: Uint8Array): BinaryRequest {
  const r = new Reader(b);
  const framing = r.varint();
  if (framing !== 0 && framing !== 2) throw new Error('not a binary HTTP request');
  const ind = framing === 2;
  const method = text(r.lengthPrefixed());
  const scheme = text(r.lengthPrefixed());
  const authority = text(r.lengthPrefixed());
  const path = text(r.lengthPrefixed());
  const headers = readFields(r, ind);
  const body = readContent(r, ind);
  readFields(r, ind); // trailers: ignored
  r.padding();
  return { method, scheme, authority, path, headers, body };
}

export function encodeResponse(res: BinaryResponse, padded = true): Uint8Array {
  const out = concatBytes(varint(1), varint(res.status), fieldSection(res.headers), lp(res.body), fieldSection([]));
  return padded ? pad(out) : out;
}

export function decodeResponse(b: Uint8Array): BinaryResponse {
  const r = new Reader(b);
  const framing = r.varint();
  if (framing !== 1 && framing !== 3) throw new Error('not a binary HTTP response');
  const ind = framing === 3;
  let status = r.varint();
  // Skip informational (1xx) responses.
  while (status >= 100 && status < 200) {
    readFields(r, ind);
    status = r.varint();
  }
  if (status < 200 || status > 599) throw new Error('bad status');
  const headers = readFields(r, ind);
  const body = readContent(r, ind);
  readFields(r, ind);
  r.padding();
  return { status, headers, body };
}
