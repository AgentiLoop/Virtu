-- Virtu forum schema (Cloudflare D1)

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  emoji TEXT NOT NULL DEFAULT '👤',
  role TEXT NOT NULL DEFAULT 'member',      -- member | moderator | admin
  banned INTEGER NOT NULL DEFAULT 0,
  bio TEXT NOT NULL DEFAULT '',
  user_handle TEXT NOT NULL,
  post_count INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  last_seen INTEGER
);

CREATE TABLE IF NOT EXISTS credentials (
  id TEXT PRIMARY KEY,                      -- base64url credential id
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  public_key TEXT NOT NULL,                 -- JWK JSON
  alg INTEGER NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  last_used INTEGER
);
CREATE INDEX IF NOT EXISTS idx_credentials_user ON credentials(user_id);

CREATE TABLE IF NOT EXISTS challenges (
  challenge TEXT PRIMARY KEY,               -- base64url
  kind TEXT NOT NULL,                       -- register | auth
  username TEXT,
  user_handle TEXT,
  emoji TEXT,
  user_id INTEGER,                          -- set when adding a passkey to an existing account
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sections (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  sort INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS categories (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  section_id INTEGER NOT NULL REFERENCES sections(id),
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  icon TEXT NOT NULL DEFAULT '💬',
  staff_only INTEGER NOT NULL DEFAULT 0,    -- only moderators/admins may start threads
  sort INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS threads (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  category_id INTEGER NOT NULL REFERENCES categories(id),
  user_id INTEGER NOT NULL REFERENCES users(id),
  title TEXT NOT NULL,
  pinned INTEGER NOT NULL DEFAULT 0,
  locked INTEGER NOT NULL DEFAULT 0,
  views INTEGER NOT NULL DEFAULT 0,
  reply_count INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  last_post_at INTEGER NOT NULL,
  last_user_id INTEGER
);
CREATE INDEX IF NOT EXISTS idx_threads_cat ON threads(category_id, pinned DESC, last_post_at DESC);

CREATE TABLE IF NOT EXISTS posts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  thread_id INTEGER NOT NULL REFERENCES threads(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id),
  body TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  edited_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_posts_thread ON posts(thread_id, id);
CREATE INDEX IF NOT EXISTS idx_posts_user ON posts(user_id, id DESC);

CREATE TABLE IF NOT EXISTS attachments (
  id TEXT PRIMARY KEY,
  post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id),
  filename TEXT NOT NULL,
  content_type TEXT NOT NULL,
  size INTEGER NOT NULL,
  downloads INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attachments_post ON attachments(post_id);

-- Starter structure
INSERT INTO sections (id, name, description, sort) VALUES
  (1, 'Virtu', 'News and community', 1),
  (2, 'Technology', 'Apple, the web and everything in between', 2),
  (3, 'Lounge', 'Everything else', 3);

INSERT INTO categories (section_id, name, description, icon, staff_only, sort) VALUES
  (1, 'Announcements', 'Official news from the Virtu team', '📣', 1, 1),
  (1, 'Introductions', 'New here? Say hello!', '👋', 0, 2),
  (1, 'Feedback', 'Ideas and bug reports for Virtu itself', '💡', 0, 3),
  (2, 'Apple & macOS', 'Macs, iPhones, Swift and Xcode', '🍎', 0, 1),
  (2, 'Web & Cloud', 'Cloudflare, Workers, JavaScript and hosting', '☁️', 0, 2),
  (2, 'Help & Support', 'Ask the community for a hand', '🛟', 0, 3),
  (3, 'Off-Topic', 'Chat about anything', '☕', 0, 1),
  (3, 'Showcase', 'Share what you have built — attachments welcome', '🎨', 0, 2);
