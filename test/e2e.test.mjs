// End-to-end test against a running worker (default: `wrangler dev --port 8799` on a fresh local D1).
// Simulates a real passkey authenticator (ES256 and Ed25519) so the server's WebAuthn checks are exercised.
// Run: BASE=http://localhost:8799 node --test test/e2e.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';

const BASE = process.env.BASE || 'http://localhost:8799';
const { subtle } = globalThis.crypto;
const enc = new TextEncoder();

const b64 = (u8) => Buffer.from(u8).toString('base64');
const b64url = (u8) => Buffer.from(u8).toString('base64url');
const fromB64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));
const sha256 = async (d) => new Uint8Array(await subtle.digest('SHA-256', d));
const concat = (...a) => { const out = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let o = 0; for (const x of a) { out.set(x, o); o += x.length; } return out; };

function cbor(v) {
  const head = (m, n) => (n < 24 ? [(m << 5) | n] : n < 256 ? [(m << 5) | 24, n] : [(m << 5) | 25, n >> 8, n & 255]);
  if (typeof v === 'number') return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (typeof v === 'string') { const b = enc.encode(v); return [...head(3, b.length), ...b]; }
  if (v instanceof Uint8Array) return [...head(2, v.length), ...v];
  if (v instanceof Map) { let out = head(5, v.size); for (const [k, x] of v) out = out.concat(cbor(k), cbor(x)); return out; }
  throw new Error('cbor: unsupported');
}

function rawToDer(raw) {
  const int = (x) => { let i = 0; while (i < x.length - 1 && x[i] === 0) i++; x = x.slice(i); if (x[0] & 0x80) x = Uint8Array.of(0, ...x); return [0x02, x.length, ...x]; };
  const r = int(raw.slice(0, 32)), s = int(raw.slice(32));
  return Uint8Array.from([0x30, r.length + s.length, ...r, ...s]);
}

class Authenticator {
  constructor(alg = 'ES256') { this.alg = alg; this.counter = 0; }
  async create(publicKey, origin) {
    const params = this.alg === 'ES256' ? { name: 'ECDSA', namedCurve: 'P-256' } : { name: 'Ed25519' };
    this.keys = await subtle.generateKey(params, true, ['sign', 'verify']);
    const jwk = await subtle.exportKey('jwk', this.keys.publicKey);
    const cose = this.alg === 'ES256'
      ? new Map([[1, 2], [3, -7], [-1, 1], [-2, new Uint8Array(Buffer.from(jwk.x, 'base64url'))], [-3, new Uint8Array(Buffer.from(jwk.y, 'base64url'))]])
      : new Map([[1, 1], [3, -8], [-1, 6], [-2, new Uint8Array(Buffer.from(jwk.x, 'base64url'))]]);
    this.credId = crypto.getRandomValues(new Uint8Array(16));
    this.rpId = publicKey.rp.id;
    this.userHandle = fromB64(publicKey.user.id);
    const clientData = enc.encode(JSON.stringify({ type: 'webauthn.create', challenge: b64url(fromB64(publicKey.challenge)), origin, crossOrigin: false }));
    const authData = concat(await sha256(enc.encode(this.rpId)), Uint8Array.of(0x45), new Uint8Array(4), new Uint8Array(16),
      Uint8Array.of(0, this.credId.length), this.credId, Uint8Array.from(cbor(cose)));
    const att = Uint8Array.from(cbor(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]])));
    return { id: b64url(this.credId), rawId: b64(this.credId), type: 'public-key', response: { clientDataJSON: b64(clientData), attestationObject: b64(att) } };
  }
  async get(publicKey, origin, { tamper = false } = {}) {
    this.counter++;
    const clientData = enc.encode(JSON.stringify({ type: 'webauthn.get', challenge: b64url(fromB64(publicKey.challenge)), origin }));
    const ctr = new Uint8Array(4); new DataView(ctr.buffer).setUint32(0, this.counter);
    const authData = concat(await sha256(enc.encode(publicKey.rpId)), Uint8Array.of(0x05), ctr);
    const data = concat(authData, await sha256(clientData));
    let sig = new Uint8Array(await subtle.sign(this.alg === 'ES256' ? { name: 'ECDSA', hash: 'SHA-256' } : { name: 'Ed25519' }, this.keys.privateKey, data));
    if (this.alg === 'ES256') sig = rawToDer(sig);
    if (tamper) sig[sig.length - 1] ^= 0xff;
    return { id: b64url(this.credId), rawId: b64(this.credId), type: 'public-key',
      response: { clientDataJSON: b64(clientData), authenticatorData: b64(authData), signature: b64(sig), userHandle: b64(this.userHandle) } };
  }
}

class Client {
  constructor() { this.cookie = ''; }
  async req(path, { method = 'GET', body, raw, headers = {} } = {}) {
    const h = { ...headers };
    if (this.cookie) h.cookie = this.cookie;
    let payload;
    if (raw !== undefined) payload = raw;
    else if (body !== undefined) { payload = JSON.stringify(body); h['content-type'] = 'application/json'; }
    const res = await fetch(BASE + path, { method, headers: h, body: payload, redirect: 'manual' });
    const sc = res.headers.get('set-cookie');
    if (sc) this.cookie = sc.split(';')[0].endsWith('=') ? '' : sc.split(';')[0];
    const ct = res.headers.get('content-type') || '';
    return { status: res.status, headers: res.headers, data: ct.includes('json') ? await res.json() : new Uint8Array(await res.arrayBuffer()) };
  }
  async register(username, auth, emoji = '🦊') {
    const begin = await this.req('/webauthn/register/begin', { method: 'POST', body: { username, emoji } });
    assert.equal(begin.status, 200, JSON.stringify(begin.data));
    const cred = await auth.create(begin.data.publicKey, BASE);
    return this.req('/webauthn/register/complete', { method: 'POST', body: cred });
  }
  async signIn(auth, username, opts) {
    const begin = await this.req('/webauthn/authenticate/begin', { method: 'POST', body: username ? { username } : {} });
    assert.equal(begin.status, 200, JSON.stringify(begin.data));
    const a = await auth.get(begin.data.publicKey, BASE, opts);
    return this.req('/webauthn/authenticate/complete', { method: 'POST', body: a });
  }
}

const uniq = (p) => `${p}${Date.now().toString(36).slice(-6)}`;

test('passkey registration + sign-in, forum flow, attachments', async () => {
  const alice = new Client();
  const aliceKey = new Authenticator('ES256');
  const aliceName = uniq('alice');

  assert.equal((await alice.req('/webauthn/username/check', { method: 'POST', body: { username: aliceName } })).data.available, true);
  const reg = await alice.register(aliceName, aliceKey);
  assert.equal(reg.status, 200, JSON.stringify(reg.data));
  assert.equal(reg.data.success, true);
  assert.ok(alice.cookie.startsWith('virtu_session='));
  assert.equal((await alice.req('/webauthn/username/check', { method: 'POST', body: { username: aliceName.toUpperCase() } })).data.available, false);

  const me = await alice.req('/api/me');
  assert.equal(me.data.user.username, aliceName);
  assert.equal(me.data.user.rank, 'Newcomer');

  // forum index has seeded sections
  const forum = await alice.req('/api/forum');
  assert.ok(forum.data.sections.length >= 3);
  const cat = forum.data.sections.flatMap((s) => s.categories).find((c) => !c.staff_only);

  // upload an attachment
  const fileBytes = enc.encode('hello virtu attachment ' + 'x'.repeat(1000));
  const up = await alice.req('/api/attachments', { method: 'POST', raw: fileBytes, headers: { 'content-type': 'text/plain', 'x-filename': encodeURIComponent('notes ✓.txt') } });
  assert.equal(up.status, 200, JSON.stringify(up.data));
  assert.equal(up.data.filename, 'notes ✓.txt');

  // new thread with the attachment
  const nt = await alice.req(`/api/categories/${cat.id}/threads`, { method: 'POST', body: { title: 'Hello Virtu', body: 'First **post**', attachments: [up.data.id] } });
  assert.equal(nt.status, 200, JSON.stringify(nt.data));
  const thread = await alice.req(`/api/threads/${nt.data.thread_id}`);
  assert.equal(thread.data.posts.length, 1);
  assert.equal(thread.data.posts[0].attachments.length, 1);
  assert.equal(thread.data.posts[0].author.post_count, 1);

  // anonymous download returns exact bytes as an attachment
  const anon = new Client();
  const dl = await anon.req(`/api/attachments/${up.data.id}`);
  assert.equal(dl.status, 200);
  assert.deepEqual(dl.data, fileBytes);
  assert.match(dl.headers.get('content-disposition'), /^attachment;.*filename\*=UTF-8''notes%20%E2%9C%93\.txt/);

  // anonymous users cannot post
  assert.equal((await anon.req(`/api/threads/${nt.data.thread_id}/posts`, { method: 'POST', body: { body: 'hi' } })).status, 401);
  assert.equal((await anon.req('/api/attachments', { method: 'POST', raw: fileBytes })).status, 401);

  // cross-origin POST blocked
  assert.equal((await alice.req(`/api/threads/${nt.data.thread_id}/posts`, { method: 'POST', body: { body: 'x' }, headers: { origin: 'https://evil.example' } })).status, 403);

  // second user with an Ed25519 passkey replies
  const bob = new Client();
  const bobKey = new Authenticator('Ed25519');
  const bobName = uniq('bob');
  const breg = await bob.register(bobName, bobKey, '🐼');
  assert.equal(breg.status, 200, JSON.stringify(breg.data));
  assert.equal(breg.data.user.role, 'member');
  const rp = await bob.req(`/api/threads/${nt.data.thread_id}/posts`, { method: 'POST', body: { body: 'Welcome!' } });
  assert.equal(rp.status, 200, JSON.stringify(rp.data));

  // bob cannot edit alice's post or touch staff-only categories
  const firstPostId = thread.data.posts[0].id;
  assert.equal((await bob.req(`/api/posts/${firstPostId}`, { method: 'PATCH', body: { body: 'hacked' } })).status, 403);
  const staffCat = forum.data.sections.flatMap((s) => s.categories).find((c) => c.staff_only);
  if (staffCat) assert.equal((await bob.req(`/api/categories/${staffCat.id}/threads`, { method: 'POST', body: { title: 'nope', body: 'nope' } })).status, 403);

  // editing: add a new image attachment and remove the old file
  const up2 = await alice.req('/api/attachments', { method: 'POST', raw: enc.encode('fake png bytes'), headers: { 'content-type': 'image/png', 'x-filename': 'pic.png' } });
  assert.equal(up2.status, 200, JSON.stringify(up2.data));
  const ed = await alice.req(`/api/posts/${firstPostId}`, { method: 'PATCH', body: { body: 'Edited', attachments: [up2.data.id], remove_attachments: [up.data.id] } });
  assert.equal(ed.status, 200, JSON.stringify(ed.data));
  const t3 = await alice.req(`/api/threads/${nt.data.thread_id}`);
  assert.deepEqual(t3.data.posts[0].attachments.map((a) => a.id), [up2.data.id]);
  assert.equal((await anon.req(`/api/attachments/${up.data.id}`)).status, 404);
  // bob cannot remove alice's attachments by editing his own post
  await bob.req(`/api/posts/${rp.data.post_id}`, { method: 'PATCH', body: { body: 'Welcome!', remove_attachments: [up2.data.id] } });
  assert.equal((await alice.req(`/api/threads/${nt.data.thread_id}`)).data.posts[0].attachments.length, 1);
  // images can be viewed inline (enlarged view) and downloaded
  const inl = await anon.req(`/api/attachments/${up2.data.id}?inline`);
  assert.match(inl.headers.get('content-disposition'), /^inline/);
  assert.equal(inl.headers.get('content-type'), 'image/png');
  assert.match((await anon.req(`/api/attachments/${up2.data.id}`)).headers.get('content-disposition'), /^attachment/);

  // sign out, sign back in with discoverable credential (no username) and with username
  await bob.req('/api/logout', { method: 'POST' });
  assert.equal((await bob.req('/api/me')).data.user, null);
  const s1 = await bob.signIn(bobKey, null);
  assert.equal(s1.status, 200, JSON.stringify(s1.data));
  assert.equal(s1.data.username, bobName);
  const s2 = await alice.signIn(aliceKey, aliceName);
  assert.equal(s2.status, 200, JSON.stringify(s2.data));

  // tampered signature is rejected
  const bad = await bob.signIn(bobKey, null, { tamper: true });
  assert.equal(bad.status, 400);
  assert.match(bad.data.error, /signature/i);

  // replaying a used challenge is rejected
  const begin = await bob.req('/webauthn/authenticate/begin', { method: 'POST', body: {} });
  const assertion = await bobKey.get(begin.data.publicKey, BASE);
  assert.equal((await bob.req('/webauthn/authenticate/complete', { method: 'POST', body: assertion })).status, 200);
  assert.equal((await bob.req('/webauthn/authenticate/complete', { method: 'POST', body: assertion })).status, 400);

  // wrong origin in client data is rejected
  const b2 = await bob.req('/webauthn/authenticate/begin', { method: 'POST', body: {} });
  const wrong = await bobKey.get(b2.data.publicKey, 'https://phish.example');
  const wr = await bob.req('/webauthn/authenticate/complete', { method: 'POST', body: wrong });
  assert.equal(wr.status, 400);
  assert.match(wr.data.error, /origin/i);

  // thread now has 2 posts; search finds it
  const t2 = await alice.req(`/api/threads/${nt.data.thread_id}`);
  assert.equal(t2.data.posts.length, 2);
  const search = await alice.req('/api/search?q=Welcome');
  assert.ok(search.data.results.some((r) => r.thread_id === nt.data.thread_id));

  // profile + members
  const prof = await anon.req(`/api/users/${bobName}`);
  assert.equal(prof.data.user.post_count, 1);
  assert.ok((await anon.req('/api/users')).data.users.length >= 2);

  // owner deletes their thread → attachment is gone
  const del = await alice.req(`/api/threads/${nt.data.thread_id}`, { method: 'DELETE' });
  assert.equal(del.status, 200, JSON.stringify(del.data));
  assert.equal((await anon.req(`/api/attachments/${up.data.id}`)).status, 404);
  assert.equal((await anon.req(`/api/users/${bobName}`)).data.user.post_count, 0);

  // SPA shell is served
  const home = await fetch(BASE + '/');
  assert.equal(home.status, 200);
  assert.match(await home.text(), /<title>Virtu/);
});
