# Virtu

A simple community forum at **https://virtu.xcf.ai**, running entirely on Cloudflare:

- **Workers** — API + static SPA (`src/index.js`, `public/`)
- **D1** — users, passkeys, sections, categories, threads, posts (`schema.sql`)
- **R2** — file attachments (bucket `virtu-attachments`)

## Features

- **Passkey sign-in** (WebAuthn) — no passwords. Same `/webauthn/*` endpoint shape and base64 conventions as chat.xcf.ai; verification is done in the Worker with WebCrypto (ES256, Ed25519, RS256, `none` attestation). Usernames work, or leave the username blank and pick a passkey (discoverable credentials). You can add more passkeys from your profile.
- Sections → categories → threads → posts, with pagination
- Usernames, emoji avatars, bios, member list, profiles
- **Ranks** by post count: Newcomer (0) · Member (5) · Regular (25) · Veteran (100) · Elite (250) · Legend (500), plus Admin / Moderator badges
- **Attachments**: upload up to 10 files per post (25 MB each, drag-drop or paste works too), download counter, inline image previews
- Light markdown (bold, italic, code, code blocks, quotes, links), quoting replies, editing, deleting
- Moderation: pin, lock, rename, delete threads; staff-only categories (like Announcements)
- Admin panel: create, rename and delete sections and categories; set member roles; ban members
- Search across thread titles and posts
- **The first account registered becomes the admin.**

## Development

```sh
npm install
npm run db:init:local          # create the local D1 schema + starter categories
npm run dev                    # http://localhost:8799
BASE=http://localhost:8799 npm test   # end-to-end test with a simulated passkey authenticator
```

## Deploy

```sh
npm run db:init:remote         # first time only
npm run deploy
```
