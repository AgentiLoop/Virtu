// Minimal WebAuthn (passkey) verification for Cloudflare Workers using WebCrypto.
// Supports ES256 (-7), EdDSA (-8) and RS256 (-257) with "none" attestation.

const dec = new TextDecoder();

export const b64 = {
  // Accepts standard or URL-safe base64, with or without padding.
  toBytes(s) {
    s = String(s).replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  },
  fromBytes(u8) {
    let s = '';
    for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
    return btoa(s);
  },
  url(u8) {
    return b64.fromBytes(u8).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  },
};

export class WebAuthnError extends Error {
  constructor(message) { super(message); this.status = 400; }
}

// Definite-length CBOR decoder (sufficient for attestation objects and COSE keys).
export function cborDecode(bytes, offset = 0) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const readLen = (info) => {
    if (info < 24) return info;
    if (info === 24) return bytes[offset++];
    if (info === 25) { const v = view.getUint16(offset); offset += 2; return v; }
    if (info === 26) { const v = view.getUint32(offset); offset += 4; return v; }
    if (info === 27) { const v = Number(view.getBigUint64(offset)); offset += 8; return v; }
    throw new WebAuthnError('CBOR: unsupported length encoding');
  };
  const item = () => {
    if (offset >= bytes.length) throw new WebAuthnError('CBOR: unexpected end of data');
    const ib = bytes[offset++];
    const major = ib >> 5, info = ib & 31;
    if (major === 7) {
      if (info === 20) return false;
      if (info === 21) return true;
      if (info === 22 || info === 23) return null;
      if (info === 26) { const v = view.getFloat32(offset); offset += 4; return v; }
      if (info === 27) { const v = view.getFloat64(offset); offset += 8; return v; }
      throw new WebAuthnError('CBOR: unsupported simple value');
    }
    const len = readLen(info);
    switch (major) {
      case 0: return len;
      case 1: return -1 - len;
      case 2: { const v = bytes.slice(offset, offset + len); offset += len; return v; }
      case 3: { const v = dec.decode(bytes.subarray(offset, offset + len)); offset += len; return v; }
      case 4: { const a = []; for (let i = 0; i < len; i++) a.push(item()); return a; }
      case 5: { const m = new Map(); for (let i = 0; i < len; i++) { const k = item(); m.set(k, item()); } return m; }
      case 6: return item(); // tag: ignore, return tagged value
    }
    throw new WebAuthnError('CBOR: bad major type');
  };
  const value = item();
  return { value, offset };
}

function parseAuthData(u8) {
  if (u8.length < 37) throw new WebAuthnError('Authenticator data too short');
  const flags = u8[32];
  const signCount = new DataView(u8.buffer, u8.byteOffset + 33, 4).getUint32(0);
  const out = { rpIdHash: u8.slice(0, 32), flags, signCount };
  if (flags & 0x40) {
    let o = 37 + 16; // skip AAGUID
    const len = (u8[o] << 8) | u8[o + 1];
    o += 2;
    out.credId = u8.slice(o, o + len);
    o += len;
    out.coseKey = cborDecode(u8, o).value;
  }
  return out;
}

function coseToJwk(m) {
  if (!(m instanceof Map)) throw new WebAuthnError('Invalid credential public key');
  const kty = m.get(1);
  if (kty === 2 && m.get(-1) === 1) {
    return { alg: -7, jwk: { kty: 'EC', crv: 'P-256', x: b64.url(m.get(-2)), y: b64.url(m.get(-3)), ext: true } };
  }
  if (kty === 1 && m.get(-1) === 6) {
    return { alg: -8, jwk: { kty: 'OKP', crv: 'Ed25519', x: b64.url(m.get(-2)), ext: true } };
  }
  if (kty === 3) {
    return { alg: -257, jwk: { kty: 'RSA', n: b64.url(m.get(-1)), e: b64.url(m.get(-2)), alg: 'RS256', ext: true } };
  }
  throw new WebAuthnError('Unsupported passkey algorithm');
}

const ALGS = {
  [-7]: { importParams: { name: 'ECDSA', namedCurve: 'P-256' }, verifyParams: { name: 'ECDSA', hash: 'SHA-256' } },
  [-8]: { importParams: { name: 'Ed25519' }, verifyParams: { name: 'Ed25519' } },
  [-257]: { importParams: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, verifyParams: { name: 'RSASSA-PKCS1-v1_5' } },
};

// ECDSA signatures from authenticators are ASN.1 DER; WebCrypto wants raw r||s.
function derToRaw(der) {
  let o = 2;
  if (der[1] & 0x80) o = 2 + (der[1] & 0x7f);
  const fix = (x) => {
    while (x.length > 32 && x[0] === 0) x = x.slice(1);
    const out = new Uint8Array(32);
    out.set(x, 32 - x.length);
    return out;
  };
  o++; const rl = der[o++]; const r = der.slice(o, o + rl); o += rl;
  o++; const sl = der[o++]; const s = der.slice(o, o + sl);
  const raw = new Uint8Array(64);
  raw.set(fix(r), 0);
  raw.set(fix(s), 32);
  return raw;
}

const sha256 = async (data) => new Uint8Array(await crypto.subtle.digest('SHA-256', data));
const equal = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

export function parseClientData(clientDataJSONb64) {
  const bytes = b64.toBytes(clientDataJSONb64);
  try { return { bytes, data: JSON.parse(dec.decode(bytes)) }; }
  catch { throw new WebAuthnError('Invalid client data'); }
}

function checkClientData(data, type, origin) {
  if (data.type !== type) throw new WebAuthnError('Unexpected WebAuthn ceremony type');
  if (data.origin !== origin) throw new WebAuthnError(`Origin mismatch (${data.origin})`);
}

async function checkRp(auth, rpId) {
  if (!equal(auth.rpIdHash, await sha256(new TextEncoder().encode(rpId)))) throw new WebAuthnError('RP ID mismatch');
  if (!(auth.flags & 0x01)) throw new WebAuthnError('User presence required');
}

// Returns { credId (base64url), jwk, alg, signCount }
export async function verifyRegistration(cred, clientData, { origin, rpId }) {
  checkClientData(clientData, 'webauthn.create', origin);
  const att = cborDecode(b64.toBytes(cred.response.attestationObject)).value;
  if (!(att instanceof Map) || !att.get('authData')) throw new WebAuthnError('Invalid attestation object');
  const auth = parseAuthData(att.get('authData'));
  await checkRp(auth, rpId);
  if (!auth.credId || !auth.coseKey) throw new WebAuthnError('No credential data in attestation');
  const { alg, jwk } = coseToJwk(auth.coseKey);
  // Make sure the key actually imports before we store it.
  await crypto.subtle.importKey('jwk', jwk, ALGS[alg].importParams, false, ['verify']);
  return { credId: b64.url(auth.credId), jwk, alg, signCount: auth.signCount };
}

// row: { public_key (JWK JSON), alg }. Returns { signCount }.
export async function verifyAuthentication(cred, clientData, clientDataBytes, row, { origin, rpId }) {
  checkClientData(clientData, 'webauthn.get', origin);
  const authData = b64.toBytes(cred.response.authenticatorData);
  const auth = parseAuthData(authData);
  await checkRp(auth, rpId);
  const algo = ALGS[row.alg];
  if (!algo) throw new WebAuthnError('Unsupported stored key');
  const key = await crypto.subtle.importKey('jwk', JSON.parse(row.public_key), algo.importParams, false, ['verify']);
  const signed = new Uint8Array(authData.length + 32);
  signed.set(authData, 0);
  signed.set(await sha256(clientDataBytes), authData.length);
  let sig = b64.toBytes(cred.response.signature);
  if (row.alg === -7) sig = derToRaw(sig);
  const ok = await crypto.subtle.verify(algo.verifyParams, key, sig, signed);
  if (!ok) throw new WebAuthnError('Passkey signature verification failed');
  return { signCount: auth.signCount };
}
