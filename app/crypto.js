// Boards web crypto (notes 263/264). Same formats as the apps' BoardCrypto.swift:
// • public keys: P-256 raw X||Y (64 bytes, base64); fingerprint = hex(SHA-256(raw))[0..12]
// • wraps: base64(JSON {epk, box}); ECDH → HKDF-SHA256(salt "boards-wrap-v1", info = board id UPPERCASE) → AES-GCM
// • files: base64(nonce 12 | ciphertext | tag) of JSON {n: name, d: base64(data)}; path prefix + hex(HMAC(name))[0..32]
// The browser's private key is made non-extractable and kept in IndexedDB on this computer only.

const te = new TextEncoder();
const td = new TextDecoder();
const subtle = crypto.subtle;

export function b64(bytes) {
  const u = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = '';
  for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000));
  return btoa(s);
}

export function unb64(s) {
  const bin = atob(s);
  const u = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
  return u;
}

export function hex(bytes) {
  return Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, '0')).join('');
}

export function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

export async function sha256(bytes) {
  return new Uint8Array(await subtle.digest('SHA-256', bytes));
}

export async function fingerprint(raw64) {
  return hex(await sha256(raw64)).slice(0, 12);
}

async function importPub(raw64) {
  const full = new Uint8Array(65);
  full[0] = 4;
  full.set(raw64, 1);
  return subtle.importKey('raw', full, { name: 'ECDH', namedCurve: 'P-256' }, true, []);
}

async function rawPub(key) {
  return new Uint8Array(await subtle.exportKey('raw', key)).slice(1);
}

// ---- identity (IndexedDB) ----

function db() {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open('boards-web', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('keys');
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}

async function idbGet(k) {
  const d = await db();
  return new Promise((resolve, reject) => {
    const q = d.transaction('keys').objectStore('keys').get(k);
    q.onsuccess = () => resolve(q.result);
    q.onerror = () => reject(q.error);
  });
}

async function idbSet(k, v) {
  const d = await db();
  return new Promise((resolve, reject) => {
    const t = d.transaction('keys', 'readwrite');
    if (v === undefined) t.objectStore('keys').delete(k); else t.objectStore('keys').put(v, k);
    t.oncomplete = () => resolve();
    t.onerror = () => reject(t.error);
  });
}

/** This browser's key for this account: { priv, pubB64, fp }. Made once; the private half can't be exported. */
export async function identity(uid) {
  const have = await idbGet('id-' + uid);
  if (have) return have;
  const pair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const raw = await rawPub(pair.publicKey);
  const id = { priv: pair.privateKey, pubB64: b64(raw), fp: await fingerprint(raw) };
  await idbSet('id-' + uid, id);
  return id;
}

export async function forgetIdentity(uid) {
  await idbSet('id-' + uid, undefined);
}

// ---- wraps ----

async function kdf(secretBits, bid) {
  const base = await subtle.importKey('raw', secretBits, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: te.encode('boards-wrap-v1'), info: te.encode(bid.toUpperCase()) },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

async function gcmOpen(key, combined) {
  const iv = combined.slice(0, 12);
  const body = combined.slice(12);
  return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv }, key, body));
}

async function gcmSeal(key, plain) {
  const iv = randomBytes(12);
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, key, plain));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv, 0);
  out.set(ct, 12);
  return out;
}

/** Board key (32 raw bytes) from a k- wrap made for this browser. */
export async function unwrap(wrapB64, priv, bid) {
  const w = JSON.parse(td.decode(unb64(wrapB64)));
  const epk = await importPub(unb64(w.epk));
  const bits = await subtle.deriveBits({ name: 'ECDH', public: epk }, priv, 256);
  const k = await kdf(bits, bid);
  return gcmOpen(k, unb64(w.box));
}

/** Wraps 32 raw key bytes for an app's public key (base64 raw X||Y). */
export async function wrap(keyBytes, pubB64, bid) {
  const pub = await importPub(unb64(pubB64));
  const eph = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const bits = await subtle.deriveBits({ name: 'ECDH', public: pub }, eph.privateKey, 256);
  const k = await kdf(bits, bid);
  const box = await gcmSeal(k, keyBytes);
  const json = JSON.stringify({ epk: b64(await rawPub(eph.publicKey)), box: b64(box) });
  return b64(te.encode(json));
}

// ---- files ----

async function aesKey(raw) {
  return subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

export async function hmacHex(keyBytes, text) {
  const k = await subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await subtle.sign('HMAC', k, te.encode(text)));
}

/** "e-…" (synced) or "x-…" (side file) path for a file name. */
export async function remotePath(prefix, name, keyBytes) {
  return prefix + (await hmacHex(keyBytes, name)).slice(0, 32);
}

export async function seal(name, dataBytes, keyBytes) {
  const json = JSON.stringify({ n: name, d: b64(dataBytes) });
  return b64(await gcmSeal(await aesKey(keyBytes), te.encode(json)));
}

export async function open(sealedB64, keyBytes) {
  const plain = await gcmOpen(await aesKey(keyBytes), unb64(sealedB64));
  const p = JSON.parse(td.decode(plain));
  return { name: p.n, data: unb64(p.d) };
}

/** Note 248: CAFRS fingerprint = hex(HMAC-SHA256(org board key, EDI_PI digits)); null when under 7 digits. */
export async function cafrsFingerprint(edipi, orgKey) {
  const digits = String(edipi ?? '').replace(/\D/g, '');
  if (digits.length < 7) return null;
  return hmacHex(orgKey, digits);
}
