/**
 * Device identities for secure aggregation against a MALICIOUS server.
 *
 * A server that lies can only be caught if phones can tell real participants
 * from ones the server made up. So each phone has a long-term Ed25519 signing
 * key, certified by an ENROLMENT AUTHORITY that is separate from the
 * aggregation server (in production: behind university SSO, one certificate
 * per student). Phones pin the authority's public key at build time.
 *
 * The certificate is only shown to the authority, to collect anonymous round
 * credentials (tokens.ts). In a round, each credential's throwaway key signs
 * two statements:
 *   - the advert: "in round R my keys are (cPk, sPk)", so the server can't
 *     substitute its own keys and read or forge shares;
 *   - the consistency check: "in round R the survivors are U3", so the server
 *     can't tell different phones different stories about who dropped out.
 */
import { ed25519 } from '@noble/curves/ed25519.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import { bytesToHex, hexToBytes, type RandomBytes } from './crypto';

const CERT_CONTEXT = 'dequad-device-cert-v1';
const ADVERT_CONTEXT = 'dequad-secagg-advert-v1';
const CONSISTENCY_CONTEXT = 'dequad-secagg-consistency-v1';

const HEX32 = /^[0-9a-f]{64}$/;
const HEX64 = /^[0-9a-f]{128}$/;
const DATE = /^\d{4}-\d{2}-\d{2}$/;

export interface DeviceCertificate {
  v: 1;
  /** Ed25519 public key of the device (hex). */
  devicePk: string;
  /** Last day (UTC, inclusive) the certificate is valid, e.g. the end of term. */
  notAfter: string;
  /** Authority's signature (hex). */
  sig: string;
}

export interface DeviceIdentity {
  /** Ed25519 secret key (hex). Never leaves the device. */
  secretKey: string;
  cert: DeviceCertificate;
}

export function signingKeyPair(randomBytes: RandomBytes) {
  const secretKey = randomBytes(32);
  return { secretKey: bytesToHex(secretKey), publicKey: bytesToHex(ed25519.getPublicKey(secretKey)) };
}

const certMessage = (devicePk: string, notAfter: string) => utf8ToBytes(`${CERT_CONTEXT}|${devicePk}|${notAfter}`);

/** Used by the enrolment authority only. */
export function issueCertificate(authoritySecretKey: string, devicePk: string, notAfter: string): DeviceCertificate {
  if (!HEX32.test(devicePk) || !DATE.test(notAfter)) throw new Error('invalid certificate request');
  const sig = ed25519.sign(certMessage(devicePk, notAfter), hexToBytes(authoritySecretKey));
  return { v: 1, devicePk, notAfter, sig: bytesToHex(sig) };
}

const safeVerify = (sig: string, msg: Uint8Array, pk: string) => {
  if (!HEX64.test(sig) || !HEX32.test(pk)) return false;
  try {
    return ed25519.verify(hexToBytes(sig), msg, hexToBytes(pk));
  } catch {
    return false;
  }
};

export function verifyCertificate(cert: unknown, authorityPk: string, now: Date): cert is DeviceCertificate {
  if (typeof cert !== 'object' || cert === null) return false;
  const c = cert as DeviceCertificate;
  if (c.v !== 1 || typeof c.devicePk !== 'string' || typeof c.notAfter !== 'string' || typeof c.sig !== 'string') return false;
  if (!DATE.test(c.notAfter) || now.toISOString().slice(0, 10) > c.notAfter) return false;
  return safeVerify(c.sig, certMessage(c.devicePk, c.notAfter), authorityPk);
}

const advertMessage = (roundId: string, cPk: string, sPk: string) =>
  utf8ToBytes(`${ADVERT_CONTEXT}|${roundId}|${cPk}|${sPk}`);

export function signAdvert(secretKey: string, roundId: string, cPk: string, sPk: string): string {
  return bytesToHex(ed25519.sign(advertMessage(roundId, cPk, sPk), hexToBytes(secretKey)));
}

export function verifyAdvert(devicePk: string, sig: unknown, roundId: string, cPk: string, sPk: string): boolean {
  return typeof sig === 'string' && safeVerify(sig, advertMessage(roundId, cPk, sPk), devicePk);
}

const consistencyMessage = (roundId: string, u3: number[]) =>
  utf8ToBytes(`${CONSISTENCY_CONTEXT}|${roundId}|${[...u3].sort((a, b) => a - b).join(',')}`);

export function signConsistency(secretKey: string, roundId: string, u3: number[]): string {
  return bytesToHex(ed25519.sign(consistencyMessage(roundId, u3), hexToBytes(secretKey)));
}

export function verifyConsistency(devicePk: string, sig: unknown, roundId: string, u3: number[]): boolean {
  return typeof sig === 'string' && safeVerify(sig, consistencyMessage(roundId, u3), devicePk);
}
