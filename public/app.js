// Virtu forum client — vanilla JS single-page app with hash routing.

const $ = (sel, el = document) => el.querySelector(sel);
const app = $('#app');
const state = { user: null };
const EMOJIS = ['👤', '😀', '😎', '🤖', '👾', '🦊', '🐱', '🐼', '🦄', '🐙', '🚀', '🌈', '🔥', '⚡', '🍎', '🎮', '🎧', '🧠'];

// ------------------------------------------------------------- utilities

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function ago(ms) {
  if (!ms) return '';
  const s = Math.round((Date.now() - ms) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  if (s < 86400 * 30) return `${Math.floor(s / 86400)}d ago`;
  return new Date(ms).toLocaleDateString();
}
const fullDate = (ms) => new Date(ms).toLocaleString();
const dateOnly = (ms) => new Date(ms).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });

function size(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

const isImage = (t) => /^image\/(png|jpe?g|gif|webp|avif)$/.test(t);
const fileIcon = (t, name) =>
  isImage(t) ? '🖼️' : /pdf/.test(t) ? '📕' : /zip|tar|gzip|7z|rar/.test(t + name) ? '🗜️' : /^audio/.test(t) ? '🎵' :
  /^video/.test(t) ? '🎬' : /^text|json|xml/.test(t) ? '📄' : '📎';

function toast(msg, type = '') {
  const t = $('#toast');
  t.textContent = msg;
  t.className = `toast ${type}`;
  t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => (t.hidden = true), 3500);
}

async function api(path, opts = {}) {
  const init = { method: opts.method || 'GET', headers: { ...(opts.headers || {}) }, credentials: 'same-origin' };
  if (opts.body !== undefined) {
    if (opts.raw) init.body = opts.body;
    else { init.body = JSON.stringify(opts.body); init.headers['content-type'] = 'application/json'; }
  }
  const res = await fetch(path, init);
  const data = await res.json().catch(() => ({}));
  if (!res.ok || data.success === false) {
    const e = new Error(data.error || `Request failed (${res.status})`);
    e.status = res.status;
    throw e;
  }
  return data;
}

// Safe, tiny markdown: escape first, then add formatting.
function render(md) {
  const blocks = [];
  let s = esc(md).replace(/```(?:[\w+-]*)\n?([\s\S]*?)```/g, (_, code) => {
    blocks.push(`<pre><code>${code.replace(/\n$/, '')}</code></pre>`);
    return `\u0000${blocks.length - 1}\u0000`;
  });
  s = s
    .replace(/`([^`\n]+)`/g, '<code>$1</code>')
    .replace(/\*\*([^*\n]+)\*\*/g, '<strong>$1</strong>')
    .replace(/(^|[^*])\*([^*\n]+)\*/g, '$1<em>$2</em>')
    .replace(/~~([^~\n]+)~~/g, '<del>$1</del>')
    .replace(/\[([^\]\n]+)\]\((https?:\/\/[^\s)]+)\)/g, '<a href="$2" target="_blank" rel="noopener nofollow ugc">$1</a>')
    .replace(/(^|[\s(])(https?:\/\/[^\s<)]+)/g, '$1<a href="$2" target="_blank" rel="noopener nofollow ugc">$2</a>');
  // quotes + paragraphs
  const out = [];
  let quote = [];
  const flushQuote = () => { if (quote.length) { out.push(`<blockquote>${quote.join('<br>')}</blockquote>`); quote = []; } };
  for (const para of s.split(/\n{2,}/)) {
    const lines = para.split('\n');
    const buf = [];
    for (const line of lines) {
      if (/^&gt; ?/.test(line)) { if (buf.length) { out.push(`<p>${buf.join('<br>')}</p>`); buf.length = 0; } quote.push(line.replace(/^&gt; ?/, '')); }
      else { flushQuote(); buf.push(line); }
    }
    flushQuote();
    if (buf.length) out.push(/^\u0000\d+\u0000$/.test(buf.join('').trim()) ? buf.join('') : `<p>${buf.join('<br>')}</p>`);
  }
  return out.join('').replace(/\u0000(\d+)\u0000/g, (_, i) => blocks[+i]);
}

const roleBadge = (role) => (role === 'admin' ? '<span class="badge admin">Admin</span>' : role === 'moderator' ? '<span class="badge moderator">Mod</span>' : '');
const userLink = (name, emoji) => `<a href="#/u/${encodeURIComponent(name)}">${emoji ? esc(emoji) + ' ' : ''}${esc(name)}</a>`;
const isStaff = () => state.user && (state.user.role === 'admin' || state.user.role === 'moderator');

function pager(base, page, pages) {
  if (pages <= 1) return '';
  let h = '<div class="pager">';
  for (let i = 1; i <= pages; i++) {
    if (pages > 9 && i > 2 && i < pages - 1 && Math.abs(i - page) > 2) { if (!h.endsWith('…</span>')) h += '<span>…</span>'; continue; }
    h += i === page ? `<span class="cur">${i}</span>` : `<a href="${base}/${i}">${i}</a>`;
  }
  return h + '</div>';
}

// ------------------------------------------------------------- passkeys (same flow as chat.xcf.ai)

const bufToB64 = (buf) => { const b = new Uint8Array(buf); let s = ''; for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]); return btoa(s); };
const b64ToBuf = (b64) => { const s = atob(b64.replace(/-/g, '+').replace(/_/g, '/')); const b = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i); return b.buffer; };

const passkey = {
  supported: () => !!(window.PublicKeyCredential && navigator.credentials?.create),

  async register(username, emoji, add = false) {
    if (!add) {
      const check = await api('/webauthn/username/check', { method: 'POST', body: { username } });
      if (!check.valid) throw new Error('Username must be 3–24 characters: letters, numbers, _ . -');
      if (!check.available) throw new Error('Username already taken');
    }
    const { publicKey } = await api('/webauthn/register/begin', { method: 'POST', body: { username, emoji, add } });
    publicKey.challenge = b64ToBuf(publicKey.challenge);
    publicKey.user.id = b64ToBuf(publicKey.user.id);
    publicKey.excludeCredentials = (publicKey.excludeCredentials || []).map((c) => ({ ...c, id: b64ToBuf(c.id) }));
    const cred = await navigator.credentials.create({ publicKey });
    if (!cred) throw new Error('Passkey creation cancelled');
    return api('/webauthn/register/complete', {
      method: 'POST',
      body: {
        id: cred.id,
        rawId: bufToB64(cred.rawId),
        type: cred.type,
        response: {
          clientDataJSON: bufToB64(cred.response.clientDataJSON),
          attestationObject: bufToB64(cred.response.attestationObject),
        },
      },
    });
  },

  async authenticate(username) {
    const { publicKey } = await api('/webauthn/authenticate/begin', { method: 'POST', body: username ? { username } : {} });
    publicKey.challenge = b64ToBuf(publicKey.challenge);
    if (publicKey.allowCredentials) publicKey.allowCredentials = publicKey.allowCredentials.map((c) => ({ ...c, id: b64ToBuf(c.id) }));
    const a = await navigator.credentials.get({ publicKey });
    if (!a) throw new Error('Passkey sign-in cancelled');
    return api('/webauthn/authenticate/complete', {
      method: 'POST',
      body: {
        id: a.id,
        rawId: bufToB64(a.rawId),
        type: a.type,
        response: {
          clientDataJSON: bufToB64(a.response.clientDataJSON),
          authenticatorData: bufToB64(a.response.authenticatorData),
          signature: bufToB64(a.response.signature),
          userHandle: a.response.userHandle ? bufToB64(a.response.userHandle) : null,
        },
      },
    });
  },
};

function friendlyError(e) {
  if (e?.name === 'NotAllowedError') return 'Passkey request was cancelled or timed out.';
  if (e?.name === 'InvalidStateError') return 'This device already has a passkey for this account.';
  if (e?.name === 'SecurityError') return 'Passkeys need HTTPS on virtu.xcf.ai.';
  return e?.message || String(e);
}

// ------------------------------------------------------------- auth UI

const dialog = $('#authDialog');
let chosenEmoji = EMOJIS[0];

function openAuth() {
  $('#authStatus').textContent = '';
  $('#authStatus').className = 'status';
  $('#emojiRow').innerHTML = EMOJIS.map((e) => `<button type="button" class="${e === chosenEmoji ? 'sel' : ''}" data-emoji="${e}">${e}</button>`).join('');
  if (!passkey.supported()) setAuthStatus('This browser does not support passkeys.', 'error');
  dialog.showModal();
  $('#authUsername').focus();
}

function setAuthStatus(msg, type = '') {
  const s = $('#authStatus');
  s.textContent = msg;
  s.className = `status ${type}`;
}

$('#emojiRow').addEventListener('click', (e) => {
  const b = e.target.closest('button[data-emoji]');
  if (!b) return;
  chosenEmoji = b.dataset.emoji;
  for (const x of $('#emojiRow').children) x.classList.toggle('sel', x === b);
});

async function authAction(kind) {
  const username = $('#authUsername').value.trim();
  const buttons = [$('#signInBtn'), $('#registerBtn')];
  buttons.forEach((b) => (b.disabled = true));
  try {
    if (kind === 'register') {
      if (!username) throw new Error('Choose a username to create your account.');
      setAuthStatus('Creating your passkey…');
      await passkey.register(username, chosenEmoji);
    } else {
      setAuthStatus('Waiting for your passkey…');
      await passkey.authenticate(username || null);
    }
    setAuthStatus('Welcome to Virtu!', 'ok');
    await loadMe();
    dialog.close();
    toast(`Signed in as ${state.user.username}`);
    router();
  } catch (e) {
    setAuthStatus(friendlyError(e), 'error');
  } finally {
    buttons.forEach((b) => (b.disabled = false));
  }
}
$('#signInBtn').addEventListener('click', () => authAction('signin'));
$('#registerBtn').addEventListener('click', () => authAction('register'));
$('#authForm').addEventListener('submit', (e) => { if (e.submitter?.value !== 'cancel') { e.preventDefault(); authAction('signin'); } });

async function loadMe() {
  const { user } = await api('/api/me');
  state.user = user;
  renderUserArea();
}

function renderUserArea() {
  const el = $('#userArea');
  if (!state.user) {
    el.innerHTML = '<button class="btn primary" id="loginBtn">🔐 Sign in</button>';
    $('#loginBtn').onclick = openAuth;
    return;
  }
  const u = state.user;
  el.innerHTML = `
    ${u.role === 'admin' ? '<a class="btn sm" href="#/admin">⚙️ Admin</a>' : ''}
    <a href="#/u/${encodeURIComponent(u.username)}" title="${esc(u.rank)}">${esc(u.emoji)} <strong>${esc(u.username)}</strong></a>
    <button class="link-btn" id="logoutBtn">Sign out</button>`;
  $('#logoutBtn').onclick = async () => {
    await api('/api/logout', { method: 'POST' });
    state.user = null;
    renderUserArea();
    toast('Signed out');
    router();
  };
}

// ------------------------------------------------------------- composer with attachments

function composer({ title = false, heading, submitLabel, initial = '', existing = [], onSubmit, onCancel }) {
  const el = document.createElement('div');
  el.className = 'composer';
  if (!state.user) {
    el.innerHTML = `<p class="muted">You need to <a href="#" data-login>sign in with a passkey</a> to post.</p>`;
    el.querySelector('[data-login]').onclick = (e) => { e.preventDefault(); openAuth(); };
    return el;
  }
  el.innerHTML = `
    <h3>${esc(heading)}</h3>
    ${title ? '<label>Title<input name="title" maxlength="150" required></label>' : ''}
    <label>Message<textarea name="body" maxlength="20000" placeholder="Write something… **bold**, *italic*, \`code\`, > quote, [link](https://…)"></textarea></label>
    <div class="uploads"></div>
    <div class="composer-foot">
      <div>
        <label class="btn sm file-btn" style="margin:0">📎 Attach files<input type="file" multiple></label>
        <span class="hint">Up to 10 files, 25 MB each</span>
      </div>
      <span>${onCancel ? '<button class="btn" data-cancel>Cancel</button> ' : ''}<button class="btn primary" data-submit>${esc(submitLabel)}</button></span>
    </div>`;
  const ta = el.querySelector('textarea');
  ta.value = initial;
  const uploadsEl = el.querySelector('.uploads');
  const uploads = []; // { id, filename, pending }
  const removed = []; // ids of existing attachments to drop on save
  let kept = existing.length;
  for (const a of existing) {
    const chip = document.createElement('span');
    chip.className = 'upload-chip';
    chip.innerHTML = `${fileIcon(a.content_type, a.filename)} ${esc(a.filename)} <span class="muted">${size(a.size)}</span> <button class="link-btn danger" title="Remove">✕</button>`;
    chip.querySelector('button').onclick = () => { removed.push(a.id); kept--; chip.remove(); };
    uploadsEl.append(chip);
  }

  async function addFiles(files) {
    for (const file of files) {
      if (uploads.length + kept >= 10) { toast('Maximum 10 attachments per post', 'error'); break; }
      if (file.size > 25 * 1024 * 1024) { toast(`${file.name} is larger than 25 MB`, 'error'); continue; }
      const entry = { filename: file.name, pending: true };
      uploads.push(entry);
      const chip = document.createElement('span');
      chip.className = 'upload-chip';
      chip.textContent = `⏳ ${file.name}`;
      uploadsEl.append(chip);
      try {
        const r = await api('/api/attachments', {
          method: 'POST', raw: true, body: file,
          headers: { 'content-type': file.type || 'application/octet-stream', 'x-filename': encodeURIComponent(file.name) },
        });
        entry.id = r.id;
        entry.pending = false;
        chip.innerHTML = `${fileIcon(r.content_type, r.filename)} ${esc(r.filename)} <span class="muted">${size(r.size)}</span> <button class="link-btn danger" title="Remove">✕</button>`;
        chip.querySelector('button').onclick = async () => {
          uploads.splice(uploads.indexOf(entry), 1);
          chip.remove();
          api(`/api/attachments/${r.id}`, { method: 'DELETE' }).catch(() => {});
        };
      } catch (e) {
        uploads.splice(uploads.indexOf(entry), 1);
        chip.classList.add('err');
        chip.textContent = `⚠️ ${file.name}: ${e.message}`;
        setTimeout(() => chip.remove(), 5000);
      }
    }
  }
  el.querySelector('input[type=file]').onchange = (e) => { addFiles([...e.target.files]); e.target.value = ''; };
  ta.addEventListener('dragover', (e) => e.preventDefault());
  ta.addEventListener('drop', (e) => { if (e.dataTransfer.files.length) { e.preventDefault(); addFiles([...e.dataTransfer.files]); } });
  ta.addEventListener('paste', (e) => { const f = [...(e.clipboardData?.files || [])]; if (f.length) { e.preventDefault(); addFiles(f); } });

  if (onCancel) {
    el.querySelector('[data-cancel]').onclick = () => {
      for (const u of uploads) if (u.id) api(`/api/attachments/${u.id}`, { method: 'DELETE' }).catch(() => {});
      onCancel();
    };
  }
  const btn = el.querySelector('[data-submit]');
  btn.onclick = async () => {
    if (uploads.some((u) => u.pending)) return toast('Wait for uploads to finish', 'error');
    btn.disabled = true;
    try {
      await onSubmit({
        title: title ? el.querySelector('input[name=title]').value : undefined,
        body: ta.value,
        attachments: uploads.map((u) => u.id),
        removed,
      });
    } catch (e) {
      toast(e.message, 'error');
      btn.disabled = false;
    }
  };
  el.insertText = (t) => { ta.value += (ta.value && !ta.value.endsWith('\n') ? '\n\n' : '') + t; ta.focus(); };
  return el;
}

// ------------------------------------------------------------- views

async function viewIndex() {
  const { sections, stats } = await api('/api/forum');
  document.title = 'Virtu — Community Forum';
  app.innerHTML = `
    <div class="hero">
      <h1>Welcome to Virtu</h1>
      <p>A friendly community forum. Sign in with a passkey — no passwords, ever.</p>
    </div>
    ${sections.map((s) => `
      <div class="section">
        <div class="section-head"><h2>${esc(s.name)}</h2><span class="muted small">${esc(s.description)}</span></div>
        ${s.categories.length ? s.categories.map((c) => `
          <div class="row">
            <div class="icon">${esc(c.icon)}</div>
            <div><a class="title" href="#/c/${c.id}">${esc(c.name)}</a> ${c.staff_only ? '<span class="badge">Staff posts</span>' : ''}
              <div class="muted small">${esc(c.description)}</div></div>
            <div class="num"><b>${c.thread_count}</b>threads</div>
            <div class="num"><b>${c.post_count}</b>posts</div>
            <div class="last">${c.last ? `<a href="#/t/${c.last.thread_id}/last">${esc(c.last.title)}</a>by ${userLink(c.last.username, c.last.emoji)} · ${ago(c.last.at)}` : 'No posts yet'}</div>
          </div>`).join('') : '<div class="empty">No categories yet</div>'}
      </div>`).join('')}
    <div class="section">
      <div class="section-head"><h2>Statistics</h2></div>
      <div class="stats">
        <span><b>${stats.threads}</b> threads</span>
        <span><b>${stats.posts}</b> posts</span>
        <span><b>${stats.users}</b> members</span>
        ${stats.newest ? `<span>Newest member: ${userLink(stats.newest.username, stats.newest.emoji)}</span>` : ''}
      </div>
    </div>`;
}

async function viewCategory(id, page = 1) {
  const { category: c, threads, pages } = await api(`/api/categories/${id}?page=${page}`);
  document.title = `${c.name} — Virtu`;
  const canPost = state.user && (!c.staff_only || isStaff());
  app.innerHTML = `
    <div class="crumbs"><a href="#/">Forums</a> › ${esc(c.section_name)}</div>
    <div class="page-head">
      <div><h1>${esc(c.icon)} ${esc(c.name)}</h1><div class="muted">${esc(c.description)}</div></div>
      ${canPost ? `<a class="btn primary" href="#/new/${c.id}">✏️ New thread</a>` : !state.user ? '<button class="btn primary" id="needLogin">🔐 Sign in to post</button>' : ''}
    </div>
    ${pager(`#/c/${c.id}`, page, pages)}
    <div class="section">
      ${threads.length ? threads.map((t) => `
        <div class="row">
          <div class="icon">${t.locked ? '🔒' : t.pinned ? '📌' : esc(t.emoji)}</div>
          <div><a class="title" href="#/t/${t.id}">${esc(t.title)}</a>
            ${t.pinned ? '<span class="badge pin">Pinned</span>' : ''} ${t.locked ? '<span class="badge lock">Locked</span>' : ''}
            <div class="muted small">by ${userLink(t.username)} · ${ago(t.created_at)}</div></div>
          <div class="num"><b>${t.reply_count}</b>replies</div>
          <div class="num"><b>${t.views}</b>views</div>
          <div class="last"><a href="#/t/${t.id}/last">Last post</a>by ${userLink(t.last_username || t.username, t.last_emoji)} · ${ago(t.last_post_at)}</div>
        </div>`).join('') : '<div class="empty">No threads yet — be the first to start one!</div>'}
    </div>
    ${pager(`#/c/${c.id}`, page, pages)}`;
  const nl = $('#needLogin');
  if (nl) nl.onclick = openAuth;
}

async function viewNewThread(catId) {
  const { category: c } = await api(`/api/categories/${catId}?page=1`);
  document.title = `New thread — Virtu`;
  app.innerHTML = `<div class="crumbs"><a href="#/">Forums</a> › <a href="#/c/${c.id}">${esc(c.name)}</a></div>`;
  app.append(composer({
    title: true,
    heading: `New thread in ${c.name}`,
    submitLabel: 'Post thread',
    onSubmit: async (d) => {
      const r = await api(`/api/categories/${c.id}/threads`, { method: 'POST', body: d });
      await loadMe();
      location.hash = `#/t/${r.thread_id}`;
    },
  }));
}

function attachmentHtml(a) {
  const href = `/api/attachments/${a.id}`;
  if (isImage(a.content_type)) {
    return `<a class="attachment image" href="${href}?inline" data-lightbox="${a.id}" data-name="${esc(a.filename)}" data-meta="${size(a.size)} · ${a.downloads} downloads" title="View ${esc(a.filename)}">
      <img src="${href}?inline" alt="${esc(a.filename)}" loading="lazy">
      <span class="fmeta">🔍 ${esc(a.filename)} · ${size(a.size)} · ${a.downloads} downloads</span></a>`;
  }
  return `<a class="attachment" href="${href}" download>
    <span style="font-size:24px">${fileIcon(a.content_type, a.filename)}</span>
    <span><div class="fname">${esc(a.filename)}</div><div class="fmeta">⬇️ ${size(a.size)} · ${a.downloads} downloads</div></span></a>`;
}

async function viewThread(id, page = 1) {
  const { thread: t, posts, page: cur, pages } = await api(`/api/threads/${id}?page=${page}`);
  document.title = `${t.title} — Virtu`;
  const staff = isStaff();
  const owner = state.user && posts[0]?.number === 1 && posts[0].author.id === state.user.id;
  app.innerHTML = `
    <div class="crumbs"><a href="#/">Forums</a> › ${esc(t.section_name)} › <a href="#/c/${t.category_id}">${esc(t.category_name)}</a></div>
    <div class="page-head">
      <h1>${t.pinned ? '📌 ' : ''}${t.locked ? '🔒 ' : ''}${esc(t.title)}</h1>
      <div>
        ${staff ? `<button class="btn sm" data-act="pin">${t.pinned ? 'Unpin' : 'Pin'}</button>
                   <button class="btn sm" data-act="lock">${t.locked ? 'Unlock' : 'Lock'}</button>` : ''}
        ${staff || owner ? '<button class="btn sm" data-act="rename">Rename</button><button class="btn sm danger" data-act="delete">Delete</button>' : ''}
      </div>
    </div>
    ${pager(`#/t/${t.id}`, cur, pages)}
    <div id="posts">${posts.map((p) => `
      <article class="post" id="post-${p.id}">
        <aside class="post-author">
          <div class="avatar">${esc(p.author.emoji)}</div>
          <div>
            <a class="name" href="#/u/${encodeURIComponent(p.author.username)}">${esc(p.author.username)}</a> ${roleBadge(p.author.role)}
            <div class="rank">${esc(p.author.rank)}</div>
            <div class="meta">${p.author.post_count} posts<br>Joined ${dateOnly(p.author.joined)}</div>
          </div>
        </aside>
        <div class="post-main">
          <div class="post-top"><span title="${fullDate(p.created_at)}">${ago(p.created_at)}${p.edited_at ? ` · edited ${ago(p.edited_at)}` : ''}</span><a href="#/t/${t.id}/${cur}" data-anchor="${p.id}">#${p.number}</a></div>
          <div class="post-body">${render(p.body)}</div>
          ${p.attachments.length ? `<div class="attachments">${p.attachments.map(attachmentHtml).join('')}</div>` : ''}
          <div class="post-actions">
            ${state.user && (!t.locked || staff) ? `<button class="link-btn" data-quote="${p.id}">❝ Quote</button>` : ''}
            ${state.user && (staff || p.author.id === state.user.id) ? `<button class="link-btn" data-edit="${p.id}">✎ Edit</button><button class="link-btn danger" data-del="${p.id}">🗑 Delete</button>` : ''}
          </div>
        </div>
      </article>`).join('')}</div>
    ${pager(`#/t/${t.id}`, cur, pages)}`;

  let reply = null;
  if (t.locked && !staff) {
    app.insertAdjacentHTML('beforeend', '<div class="composer muted">🔒 This thread is locked.</div>');
  } else {
    reply = composer({
      heading: 'Reply',
      submitLabel: 'Post reply',
      onSubmit: async (d) => {
        const r = await api(`/api/threads/${t.id}/posts`, { method: 'POST', body: d });
        await loadMe();
        const target = `#/t/${t.id}/${r.page}`;
        scrollAfterRender = r.post_id;
        if (location.hash === target) router(); else location.hash = target;
      },
    });
    app.append(reply);
  }

  const byId = Object.fromEntries(posts.map((p) => [p.id, p]));
  app.onclick = async (e) => {
    const q = e.target.closest('[data-quote]');
    const ed = e.target.closest('[data-edit]');
    const del = e.target.closest('[data-del]');
    const act = e.target.closest('[data-act]');
    const anchor = e.target.closest('[data-anchor]');
    if (anchor) { e.preventDefault(); $(`#post-${anchor.dataset.anchor}`).scrollIntoView({ behavior: 'smooth' }); }
    if (q && reply?.insertText) {
      const p = byId[q.dataset.quote];
      reply.insertText(`> **${p.author.username}** wrote:\n${p.body.split('\n').map((l) => `> ${l}`).join('\n')}\n\n`);
    }
    if (ed) editPost(byId[ed.dataset.edit]);
    if (del && confirm('Delete this post?')) {
      try {
        const r = await api(`/api/posts/${del.dataset.del}`, { method: 'DELETE' });
        toast('Post deleted');
        if (r.thread_deleted) location.hash = `#/c/${t.category_id}`; else router();
      } catch (err) { toast(err.message, 'error'); }
    }
    if (act) {
      try {
        const a = act.dataset.act;
        if (a === 'pin') await api(`/api/threads/${t.id}`, { method: 'PATCH', body: { pinned: !t.pinned } });
        if (a === 'lock') await api(`/api/threads/${t.id}`, { method: 'PATCH', body: { locked: !t.locked } });
        if (a === 'rename') {
          const title = prompt('New title', t.title);
          if (!title) return;
          await api(`/api/threads/${t.id}`, { method: 'PATCH', body: { title } });
        }
        if (a === 'delete') {
          if (!confirm('Delete this entire thread and all its attachments?')) return;
          await api(`/api/threads/${t.id}`, { method: 'DELETE' });
          location.hash = `#/c/${t.category_id}`;
          return;
        }
        router();
      } catch (err) { toast(err.message, 'error'); }
    }
  };
}

function editPost(p) {
  const art = $(`#post-${p.id} .post-main`);
  const box = composer({
    heading: 'Edit post',
    submitLabel: 'Save',
    initial: p.body,
    existing: p.attachments,
    onCancel: router,
    onSubmit: async (d) => {
      await api(`/api/posts/${p.id}`, { method: 'PATCH', body: { body: d.body, attachments: d.attachments, remove_attachments: d.removed } });
      toast('Saved');
      router();
    },
  });
  box.style.margin = '0';
  box.style.border = '0';
  art.replaceChildren(box);
}

async function viewProfile(name) {
  const { user: u, recent } = await api(`/api/users/${encodeURIComponent(name)}`);
  document.title = `${u.username} — Virtu`;
  const me = state.user && state.user.id === u.id;
  app.innerHTML = `
    <div class="crumbs"><a href="#/">Forums</a> › <a href="#/members">Members</a></div>
    <div class="profile">
      <div class="card" style="text-align:center">
        <div class="avatar">${esc(u.emoji)}</div>
        <h2 style="margin:4px 0">${esc(u.username)} ${roleBadge(u.role)}</h2>
        <div class="rank" style="color:var(--accent-2);font-weight:700">${esc(u.rank)}</div>
        ${u.banned ? '<div class="badge lock">Banned</div>' : ''}
        <p class="muted small">${u.post_count} posts · joined ${dateOnly(u.created_at)}${u.last_seen ? `<br>last seen ${ago(u.last_seen)}` : ''}</p>
        ${u.bio ? `<div class="post-body" style="padding:0;text-align:left">${render(u.bio)}</div>` : ''}
      </div>
      <div>
        ${me ? `
        <div class="card" style="margin-bottom:20px">
          <h3>Your profile</h3>
          <div class="emoji-row" id="profEmoji">${EMOJIS.map((e) => `<button type="button" class="${e === u.emoji ? 'sel' : ''}" data-emoji="${e}">${e}</button>`).join('')}</div>
          <label>Bio<textarea id="profBio" maxlength="500" style="min-height:80px">${esc(u.bio)}</textarea></label>
          <div class="composer-foot">
            <button class="btn" id="addPasskey">➕ Add another passkey</button>
            <button class="btn primary" id="saveProfile">Save profile</button>
          </div>
        </div>` : ''}
        <div class="card">
          <h3>Recent posts</h3>
          ${recent.length ? recent.map((r) => `
            <div class="recent-item"><a href="#/t/${r.thread_id}">${esc(r.title)}</a> <span class="muted small">· ${ago(r.created_at)}</span>
              <div class="muted small">${esc(r.body)}</div></div>`).join('') : '<p class="muted">No posts yet.</p>'}
        </div>
      </div>
    </div>`;
  if (me) {
    let emoji = u.emoji;
    $('#profEmoji').onclick = (e) => {
      const b = e.target.closest('button[data-emoji]');
      if (!b) return;
      emoji = b.dataset.emoji;
      for (const x of $('#profEmoji').children) x.classList.toggle('sel', x === b);
    };
    $('#saveProfile').onclick = async () => {
      try {
        await api('/api/me', { method: 'PATCH', body: { emoji, bio: $('#profBio').value } });
        await loadMe();
        toast('Profile saved');
        router();
      } catch (e) { toast(e.message, 'error'); }
    };
    $('#addPasskey').onclick = async () => {
      try { await passkey.register(u.username, emoji, true); toast('Passkey added'); }
      catch (e) { toast(friendlyError(e), 'error'); }
    };
  }
}

async function viewMembers(page = 1) {
  const { users, pages } = await api(`/api/users?page=${page}`);
  document.title = 'Members — Virtu';
  app.innerHTML = `
    <div class="crumbs"><a href="#/">Forums</a></div>
    <div class="page-head"><h1>👥 Members</h1></div>
    <div class="section members">
      ${users.map((u) => `
        <div class="row">
          <div class="icon">${esc(u.emoji)}</div>
          <div>${userLink(u.username)} ${roleBadge(u.role)} ${u.banned ? '<span class="badge lock">Banned</span>' : ''}</div>
          <div class="num"><b style="color:var(--accent-2)">${esc(u.rank)}</b>rank</div>
          <div class="num"><b>${u.post_count}</b>posts</div>
          <div class="num">${dateOnly(u.created_at)}</div>
        </div>`).join('') || '<div class="empty">No members yet</div>'}
    </div>
    ${pager('#/members', page, pages)}`;
}

async function viewSearch(q) {
  document.title = 'Search — Virtu';
  $('#searchInput').value = q;
  const { results } = await api(`/api/search?q=${encodeURIComponent(q)}`);
  app.innerHTML = `
    <div class="crumbs"><a href="#/">Forums</a></div>
    <div class="page-head"><h1>🔎 Results for “${esc(q)}”</h1></div>
    <div class="section">
      ${results.length ? results.map((r) => `
        <div class="row" style="grid-template-columns:1fr 160px">
          <div><a class="title" href="#/t/${r.thread_id}">${esc(r.title)}</a>
            <div class="muted small">${esc(r.category_name)} · by ${esc(r.username)} · ${r.reply_count} replies</div>
            ${r.snippet ? `<div class="small">${esc(r.snippet)}</div>` : ''}</div>
          <div class="muted small">${ago(r.last_post_at)}</div>
        </div>`).join('') : '<div class="empty">Nothing found.</div>'}
    </div>`;
}

async function viewAdmin() {
  if (state.user?.role !== 'admin') { app.innerHTML = '<div class="empty">Administrators only.</div>'; return; }
  document.title = 'Admin — Virtu';
  const [{ sections }, { users }] = await Promise.all([api('/api/forum'), api('/api/users')]);
  const sectionOpts = sections.map((s) => `<option value="${s.id}">${esc(s.name)}</option>`).join('');
  app.innerHTML = `
    <div class="crumbs"><a href="#/">Forums</a></div>
    <div class="page-head"><h1>⚙️ Administration</h1></div>
    <div class="admin-grid">
      <div class="card">
        <h3>Sections & categories</h3>
        <ul class="admin-list">
          ${sections.map((s) => `
            <li><strong>${esc(s.name)}</strong><span>
              <button class="link-btn" data-edit-section="${s.id}">Rename</button>
              <button class="link-btn danger" data-del-section="${s.id}">Delete</button></span></li>
            ${s.categories.map((c) => `
              <li style="padding-left:18px"><span>${esc(c.icon)} ${esc(c.name)} ${c.staff_only ? '<span class="badge">staff</span>' : ''} <span class="muted small">${c.thread_count} threads</span></span><span>
                <button class="link-btn" data-edit-cat="${c.id}">Edit</button>
                <button class="link-btn danger" data-del-cat="${c.id}">Delete</button></span></li>`).join('')}`).join('')}
        </ul>
        <h3 style="margin-top:20px">New section</h3>
        <form class="inline-form" id="newSection">
          <div class="two"><input name="name" placeholder="Name" required><input name="sort" type="number" placeholder="Order"></div>
          <input name="description" placeholder="Description">
          <button class="btn">Add section</button>
        </form>
        <h3 style="margin-top:20px">New category</h3>
        <form class="inline-form" id="newCategory">
          <div class="two"><select name="section_id">${sectionOpts}</select><input name="icon" placeholder="Icon emoji" value="💬"></div>
          <div class="two"><input name="name" placeholder="Name" required><input name="sort" type="number" placeholder="Order"></div>
          <input name="description" placeholder="Description">
          <label style="margin:0;font-weight:400"><input type="checkbox" name="staff_only" style="width:auto"> Only staff can start threads</label>
          <button class="btn">Add category</button>
        </form>
      </div>
      <div class="card">
        <h3>Members</h3>
        <ul class="admin-list">
          ${users.map((u) => `
            <li><span>${esc(u.emoji)} ${userLink(u.username)} <span class="muted small">${u.post_count} posts</span></span><span>
              ${u.id === state.user.id ? '<span class="muted small">you</span>' : `
              <select data-role="${u.id}" style="width:auto;padding:4px">
                ${['member', 'moderator', 'admin'].map((r) => `<option ${r === u.role ? 'selected' : ''}>${r}</option>`).join('')}
              </select>
              <button class="link-btn ${u.banned ? '' : 'danger'}" data-ban="${u.id}" data-banned="${u.banned ? 1 : 0}">${u.banned ? 'Unban' : 'Ban'}</button>`}
            </span></li>`).join('')}
        </ul>
      </div>
    </div>`;

  const formData = (f) => Object.fromEntries(new FormData(f).entries());
  const run = async (fn) => { try { await fn(); toast('Saved'); router(); } catch (e) { toast(e.message, 'error'); } };
  $('#newSection').onsubmit = (e) => { e.preventDefault(); run(() => api('/api/sections', { method: 'POST', body: formData(e.target) })); };
  $('#newCategory').onsubmit = (e) => {
    e.preventDefault();
    const d = formData(e.target);
    d.staff_only = !!d.staff_only;
    run(() => api('/api/categories', { method: 'POST', body: d }));
  };
  app.onchange = (e) => {
    const r = e.target.closest('[data-role]');
    if (r) run(() => api(`/api/users/${r.dataset.role}`, { method: 'PATCH', body: { role: r.value } }));
  };
  app.onclick = (e) => {
    const t = e.target;
    const cats = sections.flatMap((s) => s.categories);
    if (t.dataset.editSection) {
      const s = sections.find((x) => x.id === +t.dataset.editSection);
      const name = prompt('Section name', s.name);
      if (name) run(() => api(`/api/sections/${s.id}`, { method: 'PATCH', body: { name, description: prompt('Description', s.description) ?? s.description } }));
    }
    if (t.dataset.delSection && confirm('Delete this section?')) run(() => api(`/api/sections/${t.dataset.delSection}`, { method: 'DELETE' }));
    if (t.dataset.editCat) {
      const c = cats.find((x) => x.id === +t.dataset.editCat);
      const name = prompt('Category name', c.name);
      if (!name) return;
      const description = prompt('Description', c.description) ?? c.description;
      const icon = prompt('Icon emoji', c.icon) || c.icon;
      run(() => api(`/api/categories/${c.id}`, { method: 'PATCH', body: { name, description, icon } }));
    }
    if (t.dataset.delCat && confirm('Delete this category?')) run(() => api(`/api/categories/${t.dataset.delCat}`, { method: 'DELETE' }));
    if (t.dataset.ban) {
      const banned = t.dataset.banned !== '1';
      if (!banned || confirm('Ban this member? They will be signed out.')) run(() => api(`/api/users/${t.dataset.ban}`, { method: 'PATCH', body: { banned } }));
    }
  };
}

// ------------------------------------------------------------- router

let scrollAfterRender = null;

async function router() {
  const hash = location.hash.replace(/^#/, '') || '/';
  const [path, query = ''] = hash.split('?');
  const parts = path.split('/').filter(Boolean);
  app.onclick = null;
  app.onchange = null;
  try {
    if (!parts.length) await viewIndex();
    else if (parts[0] === 'c') await viewCategory(+parts[1], +parts[2] || 1);
    else if (parts[0] === 't') await viewThread(+parts[1], parts[2] === 'last' ? 'last' : +parts[2] || 1);
    else if (parts[0] === 'new') await viewNewThread(+parts[1]);
    else if (parts[0] === 'u') await viewProfile(decodeURIComponent(parts[1] || ''));
    else if (parts[0] === 'members') await viewMembers(+parts[1] || 1);
    else if (parts[0] === 'search') await viewSearch(new URLSearchParams(query).get('q') || '');
    else if (parts[0] === 'admin') await viewAdmin();
    else app.innerHTML = '<div class="empty">Page not found. <a href="#/">Back to forums</a></div>';
    if (scrollAfterRender) {
      $(`#post-${scrollAfterRender}`)?.scrollIntoView({ behavior: 'smooth' });
      scrollAfterRender = null;
    } else if (parts[0] === 't' && parts[2] === 'last') {
      $('#posts article:last-child')?.scrollIntoView();
    } else {
      window.scrollTo(0, 0);
    }
  } catch (e) {
    app.innerHTML = `<div class="empty">⚠️ ${esc(e.message)}<br><a href="#/">Back to forums</a></div>`;
  }
}

$('#searchForm').onsubmit = (e) => {
  e.preventDefault();
  const q = $('#searchInput').value.trim();
  if (q) location.hash = `#/search?q=${encodeURIComponent(q)}`;
};

// ------------------------------------------------------------- image lightbox

const lightbox = $('#lightbox');
document.addEventListener('click', (e) => {
  const l = e.target.closest('[data-lightbox]');
  if (!l) return;
  e.preventDefault();
  $('#lbImg').src = `/api/attachments/${l.dataset.lightbox}?inline`;
  $('#lbImg').alt = l.dataset.name;
  $('#lbName').textContent = `${l.dataset.name} · ${l.dataset.meta}`;
  $('#lbDownload').href = `/api/attachments/${l.dataset.lightbox}`;
  $('#lbDownload').download = l.dataset.name;
  lightbox.showModal();
});
$('#lbClose').onclick = () => lightbox.close();
lightbox.addEventListener('click', (e) => { if (e.target === lightbox) lightbox.close(); });
lightbox.addEventListener('close', () => $('#lbImg').removeAttribute('src'));

window.addEventListener('hashchange', router);
loadMe().catch(() => renderUserArea()).finally(router);
