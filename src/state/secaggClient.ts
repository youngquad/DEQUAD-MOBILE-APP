/**
 * Expo wiring for the secure aggregation session (src/core/secagg/session.ts).
 *
 * A round's secrets (X25519 keys, the shares other phones sent us) must
 * survive the app being closed between phases, but must not sit in plain
 * AsyncStorage. So the session is encrypted with ChaCha20-Poly1305 under a
 * random key kept in the device keychain/keystore (expo-secure-store). On web,
 * where there is no secure store, the key lives in memory only: a reload just
 * means this device drops out of the round, which the protocol tolerates.
 */
import AsyncStorage from '@react-native-async-storage/async-storage';
import * as Crypto from 'expo-crypto';
import * as SecureStore from 'expo-secure-store';
import { Platform } from 'react-native';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import { bytesToHex, hexToBytes, open, seal } from '../core/secagg/crypto';
import { signingKeyPair, verifyCertificate, type DeviceCertificate, type DeviceIdentity } from '../core/secagg/identity';
import type { CredentialWallet, Http, Session } from '../core/secagg/session';
import { daysCovered, emptyWallet, needsRefill, prune, refill, take, type Wallet } from '../core/secagg/wallet';
import { AUTHORITY_PK, ENROL_ENDPOINT, INGEST_KEY, TRIGGER_ENDPOINT } from './upload';

const KEY_NAME = 'dequad.secagg.key';
const WALLET_KEY_NAME = 'dequad.wallet.key';
const WALLET_NAME = 'dequad.wallet.v1';
const WALLET_AAD = utf8ToBytes(WALLET_NAME);
const SESSION_NAME = 'dequad.secagg.session.v1';
const AAD = utf8ToBytes(SESSION_NAME);

export const randomBytes = (n: number) => Crypto.getRandomBytes(n);

const memoryKeys = new Map<string, Uint8Array>();
async function keychainKey(name: string): Promise<Uint8Array> {
  if (Platform.OS === 'web') {
    if (!memoryKeys.has(name)) memoryKeys.set(name, randomBytes(32));
    return memoryKeys.get(name)!;
  }
  const existing = await SecureStore.getItemAsync(name);
  if (existing) return hexToBytes(existing);
  const key = randomBytes(32);
  await SecureStore.setItemAsync(name, bytesToHex(key), {
    keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
  });
  return key;
}
const storageKey = () => keychainKey(KEY_NAME);

export async function loadSession(): Promise<Session | null> {
  try {
    const raw = await AsyncStorage.getItem(SESSION_NAME);
    if (!raw) return null;
    const plain = open(await storageKey(), hexToBytes(raw), AAD);
    return JSON.parse(new TextDecoder().decode(plain)) as Session;
  } catch {
    return null; // missing key (e.g. web reload) or corrupted: start again
  }
}

export async function saveSession(session: Session | null): Promise<void> {
  if (!session) {
    await AsyncStorage.removeItem(SESSION_NAME);
    return;
  }
  const sealed = seal(await storageKey(), utf8ToBytes(JSON.stringify(session)), AAD, randomBytes);
  await AsyncStorage.setItem(SESSION_NAME, bytesToHex(sealed));
}

/** Forget the session and the key (used by "Delete everything" and when consent is withdrawn). */
export async function clearSecAgg(): Promise<void> {
  memoryKeys.delete(KEY_NAME);
  await AsyncStorage.removeItem(SESSION_NAME).catch(() => {});
  if (Platform.OS !== 'web') await SecureStore.deleteItemAsync(KEY_NAME).catch(() => {});
}

async function request(method: 'GET' | 'POST', path: string, body?: unknown, token?: string) {
  try {
    const res = await fetch(`${TRIGGER_ENDPOINT}${path}`, {
      method,
      cache: 'no-store',
      headers: {
        authorization: `Bearer ${INGEST_KEY}`,
        'content-type': 'application/json',
        ...(token ? { 'x-round-token': token } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    let parsed: unknown = null;
    try {
      parsed = await res.json();
    } catch {}
    return { status: res.status, body: parsed };
  } catch {
    return null;
  }
}

export const http: Http = {
  get: (path, token) => request('GET', path, undefined, token),
  post: (path, body, token) => request('POST', path, body, token),
};

// ---- Device identity (signed rounds) ---------------------------------------
//
// The signing key lives in the keychain/keystore and never leaves the phone. The
// certificate is public, so plain AsyncStorage is fine. On web the key is kept in
// memory only, so a reload means enrolling again.

const IDENTITY_KEY = 'dequad.device.signingKey';
const CERT_KEY = 'dequad.device.cert.v1';
let memoryIdentityKey: string | null = null;

async function getSigningSecret(): Promise<string | null> {
  if (Platform.OS === 'web') return memoryIdentityKey;
  return SecureStore.getItemAsync(IDENTITY_KEY);
}
async function setSigningSecret(hex: string) {
  if (Platform.OS === 'web') memoryIdentityKey = hex;
  else await SecureStore.setItemAsync(IDENTITY_KEY, hex, { keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY });
}

/** The enrolled identity, if there is one and its certificate is still valid. */
export async function loadIdentity(now = new Date()): Promise<DeviceIdentity | null> {
  if (!AUTHORITY_PK) return null;
  try {
    const [secretKey, raw] = await Promise.all([getSigningSecret(), AsyncStorage.getItem(CERT_KEY)]);
    if (!secretKey || !raw) return null;
    const cert = JSON.parse(raw) as DeviceCertificate;
    if (!verifyCertificate(cert, AUTHORITY_PK, now)) return null;
    if (signingKeyPair(() => hexToBytes(secretKey)).publicKey !== cert.devicePk) return null;
    return { secretKey, cert };
  } catch {
    return null;
  }
}

export type EnrolResult = { ok: true; identity: DeviceIdentity } | { ok: false; error: string };

/** Create a fresh signing key and have the enrolment authority certify it with a one-time code. */
export async function enrolDevice(code: string): Promise<EnrolResult> {
  if (!AUTHORITY_PK || !ENROL_ENDPOINT) return { ok: false, error: 'Enrolment isn’t set up in this version of the app.' };
  const keys = signingKeyPair(randomBytes);
  let res: Response;
  try {
    res = await fetch(`${ENROL_ENDPOINT}/v1/enrol`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ code: code.trim(), devicePk: keys.publicKey }),
    });
  } catch {
    return { ok: false, error: 'Couldn’t reach the enrolment service. Check your connection and try again.' };
  }
  if (res.status === 403) return { ok: false, error: 'That code isn’t valid or has already been used.' };
  if (res.status !== 201) return { ok: false, error: 'Enrolment failed. Please try again later.' };
  const cert = ((await res.json()) as { cert?: unknown }).cert;
  // Trust the certificate only if the pinned authority signed it, for the key we just made.
  if (!verifyCertificate(cert, AUTHORITY_PK, new Date()) || cert.devicePk !== keys.publicKey)
    return { ok: false, error: 'The enrolment service returned an invalid certificate.' };
  await setSigningSecret(keys.secretKey);
  await AsyncStorage.setItem(CERT_KEY, JSON.stringify(cert));
  return { ok: true, identity: { secretKey: keys.secretKey, cert } };
}

export async function clearIdentity(): Promise<void> {
  memoryIdentityKey = null;
  await clearWallet();
  await AsyncStorage.removeItem(CERT_KEY).catch(() => {});
  if (Platform.OS !== 'web') await SecureStore.deleteItemAsync(IDENTITY_KEY).catch(() => {});
}

// ---- Anonymous round credentials ---------------------------------------------
//
// Each credential is good for one round, so the wallet is encrypted like the
// session, under its own keychain key: withdrawing consent forgets round
// secrets but keeps the wallet (the authority won't re-issue a slot it has
// served); "Delete everything" removes both.

let walletLock: Promise<unknown> = Promise.resolve();
/** Wallet reads and writes go one at a time, so a refill and a round can't clobber each other. */
function withWallet<T>(fn: (w: Wallet) => Promise<{ wallet: Wallet; result: T }>): Promise<T> {
  const run = walletLock.then(async () => {
    const { wallet, result } = await fn(await loadWallet());
    await saveWallet(wallet);
    return result;
  });
  walletLock = run.catch(() => {});
  return run;
}

async function loadWallet(): Promise<Wallet> {
  try {
    const raw = await AsyncStorage.getItem(WALLET_NAME);
    if (!raw) return emptyWallet();
    const plain = open(await keychainKey(WALLET_KEY_NAME), hexToBytes(raw), WALLET_AAD);
    return JSON.parse(new TextDecoder().decode(plain)) as Wallet;
  } catch {
    return emptyWallet();
  }
}

async function saveWallet(w: Wallet): Promise<void> {
  const sealed = seal(await keychainKey(WALLET_KEY_NAME), utf8ToBytes(JSON.stringify(w)), WALLET_AAD, randomBytes);
  await AsyncStorage.setItem(WALLET_NAME, bytesToHex(sealed));
}

async function clearWallet(): Promise<void> {
  memoryKeys.delete(WALLET_KEY_NAME);
  await AsyncStorage.removeItem(WALLET_NAME).catch(() => {});
  if (Platform.OS !== 'web') await SecureStore.deleteItemAsync(WALLET_KEY_NAME).catch(() => {});
}

export interface WalletSummary {
  credentials: number;
  daysCovered: number;
  error?: string;
}

/** Top up the wallet from the authority if fewer than a few days are covered. */
export function refillWallet(identity: DeviceIdentity, now = new Date()): Promise<WalletSummary> {
  return withWallet(async (w) => {
    let wallet = prune(w, now);
    let error: string | undefined;
    if (AUTHORITY_PK && ENROL_ENDPOINT && needsRefill(wallet, now)) {
      const r = await refill(wallet, {
        post: async (path, body) => {
          try {
            const res = await fetch(`${ENROL_ENDPOINT}${path}`, {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify(body),
            });
            return { status: res.status, body: await res.json().catch(() => null) };
          } catch {
            return null;
          }
        },
        identity,
        authorityPk: AUTHORITY_PK,
        randomBytes,
        now,
        yieldTo: () => new Promise((res) => setTimeout(res, 0)),
      });
      wallet = r.wallet;
      error = r.error;
    }
    return { wallet, result: { credentials: wallet.credentials.length, daysCovered: daysCovered(wallet, now), error } };
  });
}

/** The wallet handed to the round state machine: taking a credential removes it for good. */
export const credentialWallet: CredentialWallet = {
  take: (epoch, slot) =>
    withWallet(async (w) => {
      const t = take(w, epoch, slot);
      return { wallet: t.wallet, result: t.credential };
    }),
};
