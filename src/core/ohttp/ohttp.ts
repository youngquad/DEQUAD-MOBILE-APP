/**
 * Oblivious HTTP (RFC 9458): request and response encapsulation.
 *
 * The phone encrypts each HTTP request to the gateway's public key and sends
 * it through a relay run by someone else. The relay sees the phone's network
 * address but only ciphertext; the gateway sees the request but only the
 * relay's address. Unless the two collude, nobody can link a phone's address
 * to what it sends, or link two of a phone's requests by address.
 */
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { decodeRequest, decodeResponse, encodeRequest, encodeResponse, type BinaryRequest, type BinaryResponse } from './bhttp';
import {
  AEAD_AES_128_GCM,
  AEAD_CHACHA20_POLY1305,
  AEADS,
  exportSecret,
  hkdfExpand,
  hkdfExtract,
  KDF_HKDF_SHA256,
  KEM_X25519_SHA256,
  openFirst,
  sealFirst,
  setupBaseR,
  setupBaseS,
  type Context,
  type KeyPair,
  type RandomBytes,
} from './hpke';

export const REQUEST_MEDIA_TYPE = 'message/ohttp-req';
export const RESPONSE_MEDIA_TYPE = 'message/ohttp-res';
export const KEYS_MEDIA_TYPE = 'application/ohttp-keys';
/** Problem type a gateway returns when the client used a key it doesn't hold (RFC 9458 §5.3). */
export const KEY_PROBLEM = 'https://iana.org/assignments/http-problem-types#ohttp-key';

const REQ_LABEL = 'message/bhttp request';
const RES_LABEL = 'message/bhttp response';
const Npk = 32;

export interface KeyConfig {
  keyId: number;
  kemId: number;
  publicKey: Uint8Array;
  suites: { kdfId: number; aeadId: number }[];
}

const u16 = (n: number) => new Uint8Array([n >> 8, n & 0xff]);
const readU16 = (b: Uint8Array, i: number) => (b[i] << 8) | b[i + 1];

export function encodeKeyConfig(c: KeyConfig): Uint8Array {
  return concatBytes(
    new Uint8Array([c.keyId]),
    u16(c.kemId),
    c.publicKey,
    u16(c.suites.length * 4),
    ...c.suites.map((s) => concatBytes(u16(s.kdfId), u16(s.aeadId))),
  );
}

/** application/ohttp-keys: each config prefixed with its 2-byte length. */
export const encodeKeyConfigs = (cs: KeyConfig[]) => concatBytes(...cs.map((c) => encodeKeyConfig(c)).map((b) => concatBytes(u16(b.length), b)));

export function decodeKeyConfigs(b: Uint8Array): KeyConfig[] {
  const out: KeyConfig[] = [];
  let i = 0;
  while (i < b.length) {
    if (i + 2 > b.length) throw new Error('bad key config list');
    const len = readU16(b, i);
    const c = b.subarray(i + 2, i + 2 + len);
    if (c.length !== len || len < 5) throw new Error('bad key config');
    i += 2 + len;
    const kemId = readU16(c, 1);
    if (kemId !== KEM_X25519_SHA256) continue; // a KEM we don't support: skip it
    const publicKey = c.slice(3, 3 + Npk);
    const symLen = readU16(c, 3 + Npk);
    if (publicKey.length !== Npk || symLen % 4 || 5 + Npk + symLen !== len) throw new Error('bad key config');
    const suites = [];
    for (let j = 5 + Npk; j < len; j += 4) suites.push({ kdfId: readU16(c, j), aeadId: readU16(c, j + 2) });
    out.push({ keyId: c[0], kemId, publicKey, suites });
  }
  return out;
}

const header = (keyId: number, kdfId: number, aeadId: number) =>
  concatBytes(new Uint8Array([keyId]), u16(KEM_X25519_SHA256), u16(kdfId), u16(aeadId));
const infoFor = (hdr: Uint8Array) => concatBytes(utf8ToBytes(REQ_LABEL), new Uint8Array([0]), hdr);

function responseKeys(ctx: Context, enc: Uint8Array, nonce: Uint8Array) {
  const { Nk, Nn } = ctx.aead;
  const secret = exportSecret(ctx, utf8ToBytes(RES_LABEL), Math.max(Nk, Nn));
  const prk = hkdfExtract(concatBytes(enc, nonce), secret);
  return { key: hkdfExpand(prk, 'key', Nk), nonce: hkdfExpand(prk, 'nonce', Nn) };
}

// ---- Client --------------------------------------------------------------------

/** What the client keeps to read the matching response. */
export interface ClientContext {
  ctx: Context;
  enc: Uint8Array;
}

/** Pick the first key config and suite we support. */
export function chooseKey(configs: KeyConfig[]) {
  for (const c of configs)
    for (const s of c.suites)
      if (s.kdfId === KDF_HKDF_SHA256 && (s.aeadId === AEAD_CHACHA20_POLY1305 || s.aeadId === AEAD_AES_128_GCM))
        return { config: c, aeadId: s.aeadId };
  throw new Error('no usable OHTTP key configuration');
}

export function encapsulateRequest(
  config: KeyConfig,
  aeadId: number,
  request: Uint8Array,
  randomBytes: RandomBytes,
  ephemeral?: KeyPair,
): { message: Uint8Array; context: ClientContext } {
  const hdr = header(config.keyId, KDF_HKDF_SHA256, aeadId);
  const { enc, ctx } = setupBaseS(config.publicKey, infoFor(hdr), AEADS[aeadId], randomBytes, ephemeral);
  const ct = sealFirst(ctx, new Uint8Array(0), request);
  return { message: concatBytes(hdr, enc, ct), context: { ctx, enc } };
}

export function decapsulateResponse(context: ClientContext, message: Uint8Array): Uint8Array {
  const { Nk, Nn } = context.ctx.aead;
  const n = Math.max(Nk, Nn);
  if (message.length < n + 16) throw new Error('response too short');
  const nonce = message.subarray(0, n);
  const k = responseKeys(context.ctx, context.enc, nonce);
  return context.ctx.aead.open(k.key, k.nonce, new Uint8Array(0), message.subarray(n));
}

// ---- Gateway --------------------------------------------------------------------

export interface GatewayKey {
  keyId: number;
  keyPair: KeyPair;
}

export const gatewayKeyConfig = (k: GatewayKey): KeyConfig => ({
  keyId: k.keyId,
  kemId: KEM_X25519_SHA256,
  publicKey: k.keyPair.publicKey,
  suites: [
    { kdfId: KDF_HKDF_SHA256, aeadId: AEAD_CHACHA20_POLY1305 },
    { kdfId: KDF_HKDF_SHA256, aeadId: AEAD_AES_128_GCM },
  ],
});

export class KeyMismatchError extends Error {}

export function decapsulateRequest(key: GatewayKey, message: Uint8Array): { request: Uint8Array; context: ClientContext } {
  if (message.length < 7 + Npk + 16) throw new Error('request too short');
  const keyId = message[0];
  const kemId = readU16(message, 1);
  const kdfId = readU16(message, 3);
  const aeadId = readU16(message, 5);
  if (keyId !== key.keyId || kemId !== KEM_X25519_SHA256 || kdfId !== KDF_HKDF_SHA256 || !AEADS[aeadId])
    throw new KeyMismatchError('unknown key or algorithms');
  const hdr = message.subarray(0, 7);
  const enc = message.slice(7, 7 + Npk);
  const ctx = setupBaseR(enc, key.keyPair.secretKey, infoFor(hdr), AEADS[aeadId]);
  return { request: openFirst(ctx, new Uint8Array(0), message.subarray(7 + Npk)), context: { ctx, enc } };
}

export function encapsulateResponse(context: ClientContext, response: Uint8Array, randomBytes: RandomBytes): Uint8Array {
  const { Nk, Nn } = context.ctx.aead;
  const nonce = randomBytes(Math.max(Nk, Nn));
  const k = responseKeys(context.ctx, context.enc, nonce);
  return concatBytes(nonce, context.ctx.aead.seal(k.key, k.nonce, new Uint8Array(0), response));
}

// ---- Convenience: whole HTTP messages ---------------------------------------------

export function sealRequest(configs: KeyConfig[], req: BinaryRequest, randomBytes: RandomBytes) {
  const { config, aeadId } = chooseKey(configs);
  return encapsulateRequest(config, aeadId, encodeRequest(req), randomBytes);
}
export const openResponse = (context: ClientContext, message: Uint8Array): BinaryResponse =>
  decodeResponse(decapsulateResponse(context, message));
export function openRequest(key: GatewayKey, message: Uint8Array) {
  const r = decapsulateRequest(key, message);
  return { request: decodeRequest(r.request), context: r.context };
}
export const sealResponse = (context: ClientContext, res: BinaryResponse, randomBytes: RandomBytes) =>
  encapsulateResponse(context, encodeResponse(res), randomBytes);
