// Virtu — a passkey-secured forum on Cloudflare Workers + D1 + R2.
import { b64, parseClientData, verifyRegistration, verifyAuthentication } from './webauthn.js';

class HttpError extends Error {
  constructor(message, status = 400) { super(message); this.status = status; }
}

const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers },
  });
const now = () => Date.now();
const randomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));
const randomId = (n = 24) => b64.url(randomBytes(n));

const USERNAME_RE = /^[A-Za-z0-9_.-]{3,24}$/;
const MAX_UPLOAD = 25 * 1024 * 1024;
const MAX_ATTACHMENTS = 10;
const PAGE = 20;
const SESSION_DAYS = 30;
const COOKIE = 'virtu_session';

const RANKS = [[0, 'Newcomer'], [5, 'Member'], [25, 'Regular'], [100, 'Veteran'], [250, 'Elite'], [500, 'Legend']];
const rankFor = (count) => RANKS.reduce((r, [n, name]) => (count >= n ? name : r), 'Newcomer');
const isStaff = (u) => u && (u.role === 'admin' || u.role === 'moderator');

const publicUser = (u) => u && {
  id: u.id, username: u.username, emoji: u.emoji, role: u.role, rank: rankFor(u.post_count),
  post_count: u.post_count, created_at: u.created_at, bio: u.bio || '', banned: !!u.banned,
};

const author = (r) => ({
  id: r.user_id, username: r.username, emoji: r.emoji, role: r.role,
  rank: rankFor(r.post_count), post_count: r.post_count, joined: r.joined,
});

function text(v, name, min, max) {
  const s = typeof v === 'string' ? v.trim() : '';
  if (s.length < min) throw new HttpError(`${name} is too short`);
  if (s.length > max) throw new HttpError(`${name} is too long (max ${max})`);
  return s;
}
const intParam = (v, d = 1) => Math.max(1, parseInt(v, 10) || d);

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      return await route(request, env, url);
    } catch (e) {
      if (!e.status) console.error(e);
      return json({ success: false, error: e.status ? e.message : 'Server error' }, e.status || 500);
    }
  },
};

// ---------------------------------------------------------------- sessions

function getCookie(request, name) {
  const c = request.headers.get('cookie') || '';
  for (const part of c.split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return v.join('=');
  }
  return null;
}

async function currentUser(request, env) {
  const token = getCookie(request, COOKIE);
  if (!token) return null;
  const u = await env.DB.prepare(
    'SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ? AND s.expires_at > ?'
  ).bind(token, now()).first();
  if (!u || u.banned) return null;
  return u;
}

async function startSession(env, user, url) {
  const token = randomId(32);
  await env.DB.batch([
    env.DB.prepare('INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)').bind(token, user.id, now() + SESSION_DAYS * 864e5),
    env.DB.prepare('UPDATE users SET last_seen = ? WHERE id = ?').bind(now(), user.id),
    env.DB.prepare('DELETE FROM sessions WHERE expires_at < ?').bind(now()),
  ]);
  const secure = url.protocol === 'https:' ? '; Secure' : '';
  return json(
    { success: true, username: user.username, user: publicUser(user) },
    200,
    { 'set-cookie': `${COOKIE}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}${secure}` }
  );
}

const getUserByName = (env, name) =>
  env.DB.prepare('SELECT * FROM users WHERE username = ?').bind(name).first();

async function takeChallenge(env, challenge, kind) {
  const row = await env.DB.prepare('DELETE FROM challenges WHERE challenge = ? AND kind = ? RETURNING *')
    .bind(String(challenge), kind).first();
  await env.DB.prepare('DELETE FROM challenges WHERE expires_at < ?').bind(now()).run();
  if (!row || row.expires_at < now()) throw new HttpError('Passkey request expired — please try again');
  return row;
}

// ---------------------------------------------------------------- router

async function route(request, env, url) {
  const p = url.pathname;
  const m = request.method;

  // Basic CSRF guard: state-changing requests must come from our own origin.
  if (m !== 'GET' && m !== 'HEAD') {
    const origin = request.headers.get('origin');
    if (origin && origin !== url.origin) throw new HttpError('Cross-origin request blocked', 403);
  }

  const body = async () => { try { return await request.json(); } catch { return {}; } };
  const user = await currentUser(request, env);
  const requireUser = () => { if (!user) throw new HttpError('Please sign in first', 401); return user; };
  const requireAdmin = () => { requireUser(); if (user.role !== 'admin') throw new HttpError('Administrators only', 403); return user; };
  let g;

  // ---------------- passkeys (same endpoint shape as chat.xcf.ai)
  if (p === '/webauthn/username/check' && m === 'POST') {
    const { username } = await body();
    const valid = USERNAME_RE.test(username || '');
    return json({ valid, available: valid && !(await getUserByName(env, username)) });
  }

  if (p === '/webauthn/register/begin' && m === 'POST') {
    const b = await body();
    let username, userHandle, userId = null;
    if (b.add) { // add another passkey to the signed-in account
      requireUser();
      username = user.username; userHandle = user.user_handle; userId = user.id;
    } else {
      username = String(b.username || '').trim();
      if (!USERNAME_RE.test(username)) throw new HttpError('Username must be 3–24 characters: letters, numbers, _ . -');
      if (await getUserByName(env, username)) throw new HttpError('Username already taken', 409);
      userHandle = randomId(16);
    }
    const challenge = randomBytes(32);
    await env.DB.prepare(
      'INSERT INTO challenges (challenge, kind, username, user_handle, emoji, user_id, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
    ).bind(b64.url(challenge), 'register', username, userHandle, String(b.emoji || '👤').slice(0, 8), userId, now() + 5 * 60e3).run();
    let exclude = [];
    if (userId) {
      const { results } = await env.DB.prepare('SELECT id FROM credentials WHERE user_id = ?').bind(userId).all();
      exclude = results.map((c) => ({ type: 'public-key', id: b64.fromBytes(b64.toBytes(c.id)) }));
    }
    return json({
      publicKey: {
        challenge: b64.fromBytes(challenge),
        rp: { name: 'Virtu', id: url.hostname },
        user: { id: b64.fromBytes(b64.toBytes(userHandle)), name: username, displayName: username },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -8 }, { type: 'public-key', alg: -257 }],
        authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'preferred' },
        excludeCredentials: exclude,
        timeout: 120000,
        attestation: 'none',
      },
    });
  }

  if (p === '/webauthn/register/complete' && m === 'POST') {
    const cred = await body();
    if (!cred.response?.clientDataJSON || !cred.response?.attestationObject) throw new HttpError('Malformed credential');
    const { data } = parseClientData(cred.response.clientDataJSON);
    const ch = await takeChallenge(env, data.challenge, 'register');
    const reg = await verifyRegistration(cred, data, { origin: url.origin, rpId: url.hostname });
    if (await env.DB.prepare('SELECT 1 FROM credentials WHERE id = ?').bind(reg.credId).first()) {
      throw new HttpError('This passkey is already registered', 409);
    }
    let u;
    if (ch.user_id) {
      u = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(ch.user_id).first();
    } else {
      if (await getUserByName(env, ch.username)) throw new HttpError('Username already taken', 409);
      const { n } = await env.DB.prepare('SELECT COUNT(*) AS n FROM users').first();
      u = await env.DB.prepare(
        'INSERT INTO users (username, emoji, role, user_handle, created_at) VALUES (?, ?, ?, ?, ?) RETURNING *'
      ).bind(ch.username, ch.emoji || '👤', n === 0 ? 'admin' : 'member', ch.user_handle, now()).first();
    }
    await env.DB.prepare('INSERT INTO credentials (id, user_id, public_key, alg, sign_count, created_at) VALUES (?, ?, ?, ?, ?, ?)')
      .bind(reg.credId, u.id, JSON.stringify(reg.jwk), reg.alg, reg.signCount, now()).run();
    if (ch.user_id) return json({ success: true, username: u.username, added: true });
    return startSession(env, u, url);
  }

  if (p === '/webauthn/authenticate/begin' && m === 'POST') {
    const { username } = await body();
    const challenge = randomBytes(32);
    let allowCredentials;
    if (username) {
      const u = await getUserByName(env, String(username).trim());
      if (!u) throw new HttpError('No account with that username', 404);
      const { results } = await env.DB.prepare('SELECT id FROM credentials WHERE user_id = ?').bind(u.id).all();
      allowCredentials = results.map((c) => ({ type: 'public-key', id: b64.fromBytes(b64.toBytes(c.id)) }));
    }
    await env.DB.prepare('INSERT INTO challenges (challenge, kind, username, expires_at) VALUES (?, ?, ?, ?)')
      .bind(b64.url(challenge), 'auth', username || null, now() + 5 * 60e3).run();
    return json({
      publicKey: { challenge: b64.fromBytes(challenge), rpId: url.hostname, timeout: 120000, userVerification: 'preferred', allowCredentials },
    });
  }

  if (p === '/webauthn/authenticate/complete' && m === 'POST') {
    const cred = await body();
    if (!cred.response?.clientDataJSON || !cred.response?.authenticatorData || !cred.response?.signature) {
      throw new HttpError('Malformed assertion');
    }
    const { data, bytes } = parseClientData(cred.response.clientDataJSON);
    await takeChallenge(env, data.challenge, 'auth');
    const credId = b64.url(b64.toBytes(cred.rawId || cred.id));
    const row = await env.DB.prepare('SELECT * FROM credentials WHERE id = ?').bind(credId).first();
    if (!row) throw new HttpError('This passkey is not registered on Virtu', 401);
    const { signCount } = await verifyAuthentication(cred, data, bytes, row, { origin: url.origin, rpId: url.hostname });
    if (row.sign_count > 0 && signCount > 0 && signCount <= row.sign_count) {
      throw new HttpError('Passkey counter check failed', 401);
    }
    await env.DB.prepare('UPDATE credentials SET sign_count = ?, last_used = ? WHERE id = ?').bind(signCount, now(), credId).run();
    const u = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(row.user_id).first();
    if (!u) throw new HttpError('Account not found', 401);
    if (u.banned) throw new HttpError('This account has been banned', 403);
    return startSession(env, u, url);
  }

  // ---------------- account
  if (p === '/api/me' && m === 'GET') {
    if (!user) return json({ user: null });
    const { results } = await env.DB.prepare('SELECT created_at, last_used FROM credentials WHERE user_id = ? ORDER BY created_at')
      .bind(user.id).all();
    return json({ user: publicUser(user), passkeys: results });
  }

  if (p === '/api/me' && m === 'PATCH') {
    requireUser();
    const b = await body();
    const emoji = b.emoji !== undefined ? String(b.emoji).trim().slice(0, 8) || '👤' : user.emoji;
    const bio = b.bio !== undefined ? String(b.bio).trim().slice(0, 500) : user.bio;
    await env.DB.prepare('UPDATE users SET emoji = ?, bio = ? WHERE id = ?').bind(emoji, bio, user.id).run();
    return json({ success: true });
  }

  if (p === '/api/logout' && m === 'POST') {
    const token = getCookie(request, COOKIE);
    if (token) await env.DB.prepare('DELETE FROM sessions WHERE token = ?').bind(token).run();
    return json({ success: true }, 200, { 'set-cookie': `${COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0` });
  }

  // ---------------- forum index
  if (p === '/api/forum' && m === 'GET') {
    const [sections, categories, stats, newest] = await env.DB.batch([
      env.DB.prepare('SELECT * FROM sections ORDER BY sort, id'),
      env.DB.prepare(`
        SELECT c.*,
          (SELECT COUNT(*) FROM threads t WHERE t.category_id = c.id) AS thread_count,
          (SELECT COALESCE(SUM(t.reply_count + 1), 0) FROM threads t WHERE t.category_id = c.id) AS post_count,
          (SELECT json_object('thread_id', t.id, 'title', t.title, 'at', t.last_post_at, 'username', u.username, 'emoji', u.emoji)
             FROM threads t LEFT JOIN users u ON u.id = t.last_user_id
             WHERE t.category_id = c.id ORDER BY t.last_post_at DESC LIMIT 1) AS last
        FROM categories c ORDER BY c.sort, c.id`),
      env.DB.prepare('SELECT (SELECT COUNT(*) FROM users) AS users, (SELECT COUNT(*) FROM threads) AS threads, (SELECT COUNT(*) FROM posts) AS posts'),
      env.DB.prepare('SELECT username, emoji FROM users ORDER BY id DESC LIMIT 1'),
    ]);
    return json({
      sections: sections.results.map((s) => ({
        ...s,
        categories: categories.results
          .filter((c) => c.section_id === s.id)
          .map((c) => ({ ...c, staff_only: !!c.staff_only, last: c.last ? JSON.parse(c.last) : null })),
      })),
      stats: { ...stats.results[0], newest: newest.results[0] || null },
    });
  }

  // ---------------- categories
  if ((g = p.match(/^\/api\/categories\/(\d+)$/)) && m === 'GET') {
    const id = +g[1];
    const page = intParam(url.searchParams.get('page'));
    const cat = await env.DB.prepare(
      'SELECT c.*, s.name AS section_name FROM categories c JOIN sections s ON s.id = c.section_id WHERE c.id = ?'
    ).bind(id).first();
    if (!cat) throw new HttpError('Category not found', 404);
    const [threads, count] = await env.DB.batch([
      env.DB.prepare(`
        SELECT t.*, u.username, u.emoji, lu.username AS last_username, lu.emoji AS last_emoji
        FROM threads t JOIN users u ON u.id = t.user_id LEFT JOIN users lu ON lu.id = t.last_user_id
        WHERE t.category_id = ? ORDER BY t.pinned DESC, t.last_post_at DESC LIMIT ? OFFSET ?`).bind(id, PAGE, (page - 1) * PAGE),
      env.DB.prepare('SELECT COUNT(*) AS n FROM threads WHERE category_id = ?').bind(id),
    ]);
    return json({
      category: { ...cat, staff_only: !!cat.staff_only },
      threads: threads.results,
      page,
      pages: Math.max(1, Math.ceil(count.results[0].n / PAGE)),
    });
  }

  if ((g = p.match(/^\/api\/categories\/(\d+)\/threads$/)) && m === 'POST') {
    requireUser();
    const cat = await env.DB.prepare('SELECT * FROM categories WHERE id = ?').bind(+g[1]).first();
    if (!cat) throw new HttpError('Category not found', 404);
    if (cat.staff_only && !isStaff(user)) throw new HttpError('Only staff can start threads here', 403);
    const b = await body();
    const title = text(b.title, 'Title', 3, 150);
    const content = text(b.body, 'Post', 1, 20000);
    const t = now();
    const thread = await env.DB.prepare(
      'INSERT INTO threads (category_id, user_id, title, created_at, last_post_at, last_user_id) VALUES (?, ?, ?, ?, ?, ?) RETURNING id'
    ).bind(cat.id, user.id, title, t, t, user.id).first();
    const post = await env.DB.prepare('INSERT INTO posts (thread_id, user_id, body, created_at) VALUES (?, ?, ?, ?) RETURNING id')
      .bind(thread.id, user.id, content, t).first();
    await linkAttachments(env, b.attachments, post.id, user.id);
    await env.DB.prepare('UPDATE users SET post_count = post_count + 1 WHERE id = ?').bind(user.id).run();
    return json({ success: true, thread_id: thread.id });
  }

  if (p === '/api/categories' && m === 'POST') {
    requireAdmin();
    const b = await body();
    if (!(await env.DB.prepare('SELECT 1 FROM sections WHERE id = ?').bind(+b.section_id).first())) throw new HttpError('Section not found', 404);
    const r = await env.DB.prepare(
      'INSERT INTO categories (section_id, name, description, icon, staff_only, sort) VALUES (?, ?, ?, ?, ?, ?) RETURNING id'
    ).bind(+b.section_id, text(b.name, 'Name', 1, 60), String(b.description || '').slice(0, 200), String(b.icon || '💬').slice(0, 8), b.staff_only ? 1 : 0, +b.sort || 0).first();
    return json({ success: true, id: r.id });
  }

  if ((g = p.match(/^\/api\/categories\/(\d+)$/)) && m === 'PATCH') {
    requireAdmin();
    const cat = await env.DB.prepare('SELECT * FROM categories WHERE id = ?').bind(+g[1]).first();
    if (!cat) throw new HttpError('Category not found', 404);
    const b = await body();
    await env.DB.prepare('UPDATE categories SET section_id = ?, name = ?, description = ?, icon = ?, staff_only = ?, sort = ? WHERE id = ?').bind(
      b.section_id !== undefined ? +b.section_id : cat.section_id,
      b.name !== undefined ? text(b.name, 'Name', 1, 60) : cat.name,
      b.description !== undefined ? String(b.description).slice(0, 200) : cat.description,
      b.icon !== undefined ? String(b.icon).slice(0, 8) : cat.icon,
      b.staff_only !== undefined ? (b.staff_only ? 1 : 0) : cat.staff_only,
      b.sort !== undefined ? +b.sort || 0 : cat.sort,
      cat.id
    ).run();
    return json({ success: true });
  }

  if ((g = p.match(/^\/api\/categories\/(\d+)$/)) && m === 'DELETE') {
    requireAdmin();
    if (await env.DB.prepare('SELECT 1 FROM threads WHERE category_id = ?').bind(+g[1]).first()) {
      throw new HttpError('Category still has threads — move or delete them first', 409);
    }
    await env.DB.prepare('DELETE FROM categories WHERE id = ?').bind(+g[1]).run();
    return json({ success: true });
  }

  // ---------------- sections (admin)
  if (p === '/api/sections' && m === 'POST') {
    requireAdmin();
    const b = await body();
    const r = await env.DB.prepare('INSERT INTO sections (name, description, sort) VALUES (?, ?, ?) RETURNING id')
      .bind(text(b.name, 'Name', 1, 60), String(b.description || '').slice(0, 200), +b.sort || 0).first();
    return json({ success: true, id: r.id });
  }

  if ((g = p.match(/^\/api\/sections\/(\d+)$/)) && m === 'PATCH') {
    requireAdmin();
    const s = await env.DB.prepare('SELECT * FROM sections WHERE id = ?').bind(+g[1]).first();
    if (!s) throw new HttpError('Section not found', 404);
    const b = await body();
    await env.DB.prepare('UPDATE sections SET name = ?, description = ?, sort = ? WHERE id = ?').bind(
      b.name !== undefined ? text(b.name, 'Name', 1, 60) : s.name,
      b.description !== undefined ? String(b.description).slice(0, 200) : s.description,
      b.sort !== undefined ? +b.sort || 0 : s.sort,
      s.id
    ).run();
    return json({ success: true });
  }

  if ((g = p.match(/^\/api\/sections\/(\d+)$/)) && m === 'DELETE') {
    requireAdmin();
    if (await env.DB.prepare('SELECT 1 FROM categories WHERE section_id = ?').bind(+g[1]).first()) {
      throw new HttpError('Section still has categories', 409);
    }
    await env.DB.prepare('DELETE FROM sections WHERE id = ?').bind(+g[1]).run();
    return json({ success: true });
  }

  // ---------------- threads
  if ((g = p.match(/^\/api\/threads\/(\d+)$/)) && m === 'GET') {
    const id = +g[1];
    const thread = await env.DB.prepare(`
      SELECT t.*, c.name AS category_name, c.section_id, s.name AS section_name
      FROM threads t JOIN categories c ON c.id = t.category_id JOIN sections s ON s.id = c.section_id WHERE t.id = ?`).bind(id).first();
    if (!thread) throw new HttpError('Thread not found', 404);
    const total = thread.reply_count + 1;
    const pages = Math.max(1, Math.ceil(total / PAGE));
    const pageParam = url.searchParams.get('page');
    const page = pageParam === 'last' ? pages : Math.min(intParam(pageParam), pages);
    const { results: posts } = await env.DB.prepare(`
      SELECT p.*, u.username, u.emoji, u.role, u.post_count, u.created_at AS joined
      FROM posts p JOIN users u ON u.id = p.user_id WHERE p.thread_id = ? ORDER BY p.id LIMIT ? OFFSET ?`)
      .bind(id, PAGE, (page - 1) * PAGE).all();
    let attachments = [];
    if (posts.length) {
      const ids = posts.map((x) => x.id);
      ({ results: attachments } = await env.DB.prepare(
        `SELECT id, post_id, filename, content_type, size, downloads FROM attachments WHERE post_id IN (${ids.map(() => '?').join(',')}) ORDER BY created_at`
      ).bind(...ids).all());
    }
    await env.DB.prepare('UPDATE threads SET views = views + 1 WHERE id = ?').bind(id).run();
    return json({
      thread: { ...thread, pinned: !!thread.pinned, locked: !!thread.locked },
      posts: posts.map((x, i) => ({
        id: x.id, body: x.body, created_at: x.created_at, edited_at: x.edited_at,
        number: (page - 1) * PAGE + i + 1,
        author: author(x),
        attachments: attachments.filter((a) => a.post_id === x.id),
      })),
      page,
      pages,
    });
  }

  if ((g = p.match(/^\/api\/threads\/(\d+)\/posts$/)) && m === 'POST') {
    requireUser();
    const thread = await env.DB.prepare('SELECT * FROM threads WHERE id = ?').bind(+g[1]).first();
    if (!thread) throw new HttpError('Thread not found', 404);
    if (thread.locked && !isStaff(user)) throw new HttpError('This thread is locked', 403);
    const b = await body();
    const content = text(b.body, 'Post', 1, 20000);
    const t = now();
    const post = await env.DB.prepare('INSERT INTO posts (thread_id, user_id, body, created_at) VALUES (?, ?, ?, ?) RETURNING id')
      .bind(thread.id, user.id, content, t).first();
    await linkAttachments(env, b.attachments, post.id, user.id);
    await env.DB.batch([
      env.DB.prepare('UPDATE threads SET reply_count = reply_count + 1, last_post_at = ?, last_user_id = ? WHERE id = ?').bind(t, user.id, thread.id),
      env.DB.prepare('UPDATE users SET post_count = post_count + 1 WHERE id = ?').bind(user.id),
    ]);
    return json({ success: true, post_id: post.id, page: Math.ceil((thread.reply_count + 2) / PAGE) });
  }

  if ((g = p.match(/^\/api\/threads\/(\d+)$/)) && m === 'PATCH') {
    requireUser();
    const thread = await env.DB.prepare('SELECT * FROM threads WHERE id = ?').bind(+g[1]).first();
    if (!thread) throw new HttpError('Thread not found', 404);
    const staff = isStaff(user);
    if (!staff && thread.user_id !== user.id) throw new HttpError('Not allowed', 403);
    const b = await body();
    if (!staff && (b.pinned !== undefined || b.locked !== undefined || b.category_id !== undefined)) {
      throw new HttpError('Moderators only', 403);
    }
    if (b.category_id !== undefined && !(await env.DB.prepare('SELECT 1 FROM categories WHERE id = ?').bind(+b.category_id).first())) {
      throw new HttpError('Category not found', 404);
    }
    await env.DB.prepare('UPDATE threads SET title = ?, pinned = ?, locked = ?, category_id = ? WHERE id = ?').bind(
      b.title !== undefined ? text(b.title, 'Title', 3, 150) : thread.title,
      b.pinned !== undefined ? (b.pinned ? 1 : 0) : thread.pinned,
      b.locked !== undefined ? (b.locked ? 1 : 0) : thread.locked,
      b.category_id !== undefined ? +b.category_id : thread.category_id,
      thread.id
    ).run();
    return json({ success: true });
  }

  if ((g = p.match(/^\/api\/threads\/(\d+)$/)) && m === 'DELETE') {
    requireUser();
    const thread = await env.DB.prepare('SELECT * FROM threads WHERE id = ?').bind(+g[1]).first();
    if (!thread) throw new HttpError('Thread not found', 404);
    if (!isStaff(user) && thread.user_id !== user.id) throw new HttpError('Not allowed', 403);
    await deleteThread(env, thread.id);
    return json({ success: true, category_id: thread.category_id });
  }

  // ---------------- posts
  if ((g = p.match(/^\/api\/posts\/(\d+)$/)) && m === 'PATCH') {
    requireUser();
    const post = await env.DB.prepare('SELECT * FROM posts WHERE id = ?').bind(+g[1]).first();
    if (!post) throw new HttpError('Post not found', 404);
    if (!isStaff(user) && post.user_id !== user.id) throw new HttpError('Not allowed', 403);
    const b = await body();
    const content = text(b.body, 'Post', 1, 20000);
    const remove = (Array.isArray(b.remove_attachments) ? b.remove_attachments : [])
      .filter((x) => typeof x === 'string' && /^[A-Za-z0-9_-]+$/.test(x)).slice(0, 50);
    if (remove.length) {
      const where = `post_id = ? AND id IN (${remove.map(() => '?').join(',')})`;
      await deleteAttachmentObjects(env, where, [post.id, ...remove]);
      await env.DB.prepare(`DELETE FROM attachments WHERE ${where}`).bind(post.id, ...remove).run();
    }
    await env.DB.prepare('UPDATE posts SET body = ?, edited_at = ? WHERE id = ?').bind(content, now(), post.id).run();
    await linkAttachments(env, b.attachments, post.id, user.id);
    return json({ success: true });
  }

  if ((g = p.match(/^\/api\/posts\/(\d+)$/)) && m === 'DELETE') {
    requireUser();
    const post = await env.DB.prepare('SELECT * FROM posts WHERE id = ?').bind(+g[1]).first();
    if (!post) throw new HttpError('Post not found', 404);
    if (!isStaff(user) && post.user_id !== user.id) throw new HttpError('Not allowed', 403);
    const first = await env.DB.prepare('SELECT id FROM posts WHERE thread_id = ? ORDER BY id LIMIT 1').bind(post.thread_id).first();
    if (first.id === post.id) {
      await deleteThread(env, post.thread_id);
      return json({ success: true, thread_deleted: true });
    }
    await deleteAttachmentObjects(env, 'post_id = ?', [post.id]);
    await env.DB.batch([
      env.DB.prepare('DELETE FROM attachments WHERE post_id = ?').bind(post.id),
      env.DB.prepare('DELETE FROM posts WHERE id = ?').bind(post.id),
      env.DB.prepare('UPDATE users SET post_count = MAX(0, post_count - 1) WHERE id = ?').bind(post.user_id),
      env.DB.prepare(`UPDATE threads SET reply_count = MAX(0, reply_count - 1),
        last_post_at = COALESCE((SELECT MAX(created_at) FROM posts WHERE thread_id = ?), created_at),
        last_user_id = COALESCE((SELECT user_id FROM posts WHERE thread_id = ? ORDER BY id DESC LIMIT 1), user_id)
        WHERE id = ?`).bind(post.thread_id, post.thread_id, post.thread_id),
    ]);
    return json({ success: true });
  }

  // ---------------- attachments
  if (p === '/api/attachments' && m === 'POST') {
    requireUser();
    const len = +request.headers.get('content-length') || 0;
    if (len > MAX_UPLOAD) throw new HttpError('File is larger than 25 MB', 413);
    const data = await request.arrayBuffer();
    if (data.byteLength === 0) throw new HttpError('Empty file');
    if (data.byteLength > MAX_UPLOAD) throw new HttpError('File is larger than 25 MB', 413);
    let filename = 'file';
    try { filename = decodeURIComponent(request.headers.get('x-filename') || 'file'); } catch {}
    filename = filename.replace(/[\\/\x00-\x1f"]/g, '_').slice(0, 200) || 'file';
    const contentType = (request.headers.get('content-type') || 'application/octet-stream').split(';')[0].slice(0, 100);
    const id = randomId(18);
    await env.FILES.put(`attachments/${id}`, data, { httpMetadata: { contentType } });
    await env.DB.prepare('INSERT INTO attachments (id, user_id, filename, content_type, size, created_at) VALUES (?, ?, ?, ?, ?, ?)')
      .bind(id, user.id, filename, contentType, data.byteLength, now()).run();
    return json({ success: true, id, filename, content_type: contentType, size: data.byteLength });
  }

  if ((g = p.match(/^\/api\/attachments\/([A-Za-z0-9_-]+)$/)) && m === 'GET') {
    const a = await env.DB.prepare('SELECT * FROM attachments WHERE id = ?').bind(g[1]).first();
    if (!a) throw new HttpError('Attachment not found', 404);
    const obj = await env.FILES.get(`attachments/${a.id}`);
    if (!obj) throw new HttpError('File missing from storage', 404);
    const inlineOk = url.searchParams.has('inline') && /^image\/(png|jpe?g|gif|webp|avif)$/.test(a.content_type);
    if (!inlineOk) await env.DB.prepare('UPDATE attachments SET downloads = downloads + 1 WHERE id = ?').bind(a.id).run();
    const ascii = a.filename.replace(/[^\x20-\x7e]/g, '_');
    return new Response(obj.body, {
      headers: {
        'content-type': inlineOk ? a.content_type : 'application/octet-stream',
        'content-length': String(a.size),
        'content-disposition': `${inlineOk ? 'inline' : 'attachment'}; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(a.filename)}`,
        'x-content-type-options': 'nosniff',
        'cache-control': 'public, max-age=86400',
        'content-security-policy': "default-src 'none'; sandbox",
      },
    });
  }

  if ((g = p.match(/^\/api\/attachments\/([A-Za-z0-9_-]+)$/)) && m === 'DELETE') {
    requireUser();
    const a = await env.DB.prepare('SELECT * FROM attachments WHERE id = ?').bind(g[1]).first();
    if (!a) throw new HttpError('Attachment not found', 404);
    if (!isStaff(user) && a.user_id !== user.id) throw new HttpError('Not allowed', 403);
    await env.FILES.delete(`attachments/${a.id}`);
    await env.DB.prepare('DELETE FROM attachments WHERE id = ?').bind(a.id).run();
    return json({ success: true });
  }

  // ---------------- members
  if (p === '/api/users' && m === 'GET') {
    const page = intParam(url.searchParams.get('page'));
    const [list, count] = await env.DB.batch([
      env.DB.prepare('SELECT * FROM users ORDER BY post_count DESC, id LIMIT ? OFFSET ?').bind(50, (page - 1) * 50),
      env.DB.prepare('SELECT COUNT(*) AS n FROM users'),
    ]);
    return json({ users: list.results.map(publicUser), page, pages: Math.max(1, Math.ceil(count.results[0].n / 50)) });
  }

  if ((g = p.match(/^\/api\/users\/([A-Za-z0-9_.-]+)$/)) && m === 'GET') {
    const u = await getUserByName(env, g[1]);
    if (!u) throw new HttpError('User not found', 404);
    const { results } = await env.DB.prepare(`
      SELECT p.id, p.body, p.created_at, t.id AS thread_id, t.title FROM posts p JOIN threads t ON t.id = p.thread_id
      WHERE p.user_id = ? ORDER BY p.id DESC LIMIT 15`).bind(u.id).all();
    return json({ user: { ...publicUser(u), last_seen: u.last_seen }, recent: results.map((r) => ({ ...r, body: r.body.slice(0, 240) })) });
  }

  if ((g = p.match(/^\/api\/users\/(\d+)$/)) && m === 'PATCH') {
    requireAdmin();
    const target = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(+g[1]).first();
    if (!target) throw new HttpError('User not found', 404);
    if (target.id === user.id) throw new HttpError('You cannot change your own role or ban yourself');
    const b = await body();
    const role = b.role !== undefined ? b.role : target.role;
    if (!['member', 'moderator', 'admin'].includes(role)) throw new HttpError('Invalid role');
    const banned = b.banned !== undefined ? (b.banned ? 1 : 0) : target.banned;
    await env.DB.prepare('UPDATE users SET role = ?, banned = ? WHERE id = ?').bind(role, banned, target.id).run();
    if (banned) await env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(target.id).run();
    return json({ success: true });
  }

  // ---------------- search
  if (p === '/api/search' && m === 'GET') {
    const q = (url.searchParams.get('q') || '').trim();
    if (q.length < 2) return json({ results: [] });
    const like = `%${q.replace(/[%_\\]/g, (c) => '\\' + c)}%`;
    const { results } = await env.DB.prepare(`
      SELECT t.id AS thread_id, t.title, t.last_post_at, t.reply_count, c.name AS category_name, u.username,
        (SELECT body FROM posts WHERE thread_id = t.id AND body LIKE ?1 ESCAPE '\\' ORDER BY id LIMIT 1) AS snippet
      FROM threads t JOIN categories c ON c.id = t.category_id JOIN users u ON u.id = t.user_id
      WHERE t.title LIKE ?1 ESCAPE '\\' OR EXISTS (SELECT 1 FROM posts p WHERE p.thread_id = t.id AND p.body LIKE ?1 ESCAPE '\\')
      ORDER BY t.last_post_at DESC LIMIT 50`).bind(like).all();
    return json({ results: results.map((r) => ({ ...r, snippet: r.snippet ? r.snippet.slice(0, 200) : '' })) });
  }

  if (p.startsWith('/api/') || p.startsWith('/webauthn/')) throw new HttpError('Not found', 404);
  return env.ASSETS.fetch(request);
}

// ---------------------------------------------------------------- helpers

async function linkAttachments(env, ids, postId, userId) {
  if (!Array.isArray(ids) || !ids.length) return;
  const clean = ids.filter((x) => typeof x === 'string' && /^[A-Za-z0-9_-]+$/.test(x)).slice(0, MAX_ATTACHMENTS);
  if (!clean.length) return;
  const { n } = await env.DB.prepare('SELECT COUNT(*) AS n FROM attachments WHERE post_id = ?').bind(postId).first();
  const room = MAX_ATTACHMENTS - n;
  if (room <= 0) return;
  const use = clean.slice(0, room);
  await env.DB.prepare(
    `UPDATE attachments SET post_id = ? WHERE user_id = ? AND post_id IS NULL AND id IN (${use.map(() => '?').join(',')})`
  ).bind(postId, userId, ...use).run();
}

async function deleteAttachmentObjects(env, where, binds) {
  const { results } = await env.DB.prepare(`SELECT id FROM attachments WHERE ${where}`).bind(...binds).all();
  if (results.length) await env.FILES.delete(results.map((a) => `attachments/${a.id}`));
}

async function deleteThread(env, threadId) {
  const sub = 'post_id IN (SELECT id FROM posts WHERE thread_id = ?)';
  await deleteAttachmentObjects(env, sub, [threadId]);
  await env.DB.batch([
    env.DB.prepare('UPDATE users SET post_count = MAX(0, post_count - (SELECT COUNT(*) FROM posts WHERE thread_id = ?1 AND user_id = users.id)) WHERE id IN (SELECT user_id FROM posts WHERE thread_id = ?1)').bind(threadId),
    env.DB.prepare(`DELETE FROM attachments WHERE ${sub}`).bind(threadId),
    env.DB.prepare('DELETE FROM posts WHERE thread_id = ?').bind(threadId),
    env.DB.prepare('DELETE FROM threads WHERE id = ?').bind(threadId),
  ]);
}
