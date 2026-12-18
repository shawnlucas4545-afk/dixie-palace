'use strict';
/*
 * The Dixie Palace — entertainment-only casino games.
 * Credits have NO cash value. No deposits, purchases, or payouts.
 *
 * Database: Postgres when DATABASE_URL is set (production: Neon free tier),
 * otherwise local SQLite via Node >= 22.5 built-in node:sqlite (dev only).
 * Only dependency is `pg`, used solely for the Postgres path.
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = parseInt(process.env.PORT || '3000', 10);
const DATABASE_URL = process.env.DATABASE_URL || '';
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'data', 'dixie-palace.db');
const STARTING_CREDITS = parseInt(process.env.STARTING_CREDITS || '1000', 10);
const MAX_BET = parseInt(process.env.MAX_BET || '10000', 10);
const SESSION_DAYS = 30;
const USE_PG = !!DATABASE_URL;

let pool = null;    // Postgres pool (production)
let sqlite = null;  // SQLite handle (local dev only)
if (USE_PG) {
  const { Pool } = require('pg');
  pool = new Pool({
    connectionString: DATABASE_URL,
    max: 5,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 15000, // Neon compute may need a moment to wake
  });
  pool.on('error', (err) => console.error('[dixie-palace] Postgres pool error:', err.message));
} else {
  const { DatabaseSync } = require('node:sqlite');
  fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
  sqlite = new DatabaseSync(DB_PATH);
  sqlite.exec('PRAGMA journal_mode = WAL;');
}

// Tiny query layer so the rest of the app is database-agnostic.
// SQL is written with `?` placeholders; they become $1, $2, ... for Postgres.
function toPgSql(sql) {
  let i = 0;
  return sql.replace(/\?/g, () => '$' + (++i));
}
async function q(sql, params = [], exec = null) {
  if (USE_PG) {
    const runner = exec || pool;
    const result = await runner.query(toPgSql(sql), params);
    return result.rows;
  }
  const stmt = sqlite.prepare(sql.replace(/ FOR UPDATE\b/g, ''));
  if (/^\s*(SELECT|INSERT[\s\S]*RETURNING)/i.test(sql)) return stmt.all(...params);
  stmt.run(...params);
  return [];
}
async function one(sql, params = [], exec = null) {
  const rows = await q(sql, params, exec);
  return rows[0] || null;
}
// Run fn(exec) inside a transaction. For SQLite the single connection is the
// executor; callers that need atomicity also hold creditMutex (below), which
// keeps local dev safe from interleaved async requests.
async function withTx(fn) {
  if (USE_PG) {
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const out = await fn(client);
      await client.query('COMMIT');
      return out;
    } catch (e) {
      try { await client.query('ROLLBACK'); } catch (_) {}
      throw e;
    } finally {
      client.release();
    }
  }
  sqlite.exec('BEGIN IMMEDIATE');
  try {
    const out = await fn(null);
    sqlite.exec('COMMIT');
    return out;
  } catch (e) {
    try { sqlite.exec('ROLLBACK'); } catch (_) {}
    throw e;
  }
}
// Serialize credit changes so balances stay exact under concurrent requests.
let creditChain = Promise.resolve();
function creditMutex(fn) {
  const run = creditChain.then(fn, fn);
  creditChain = run.then(() => {}, () => {});
  return run;
}

async function initDb() {
  if (USE_PG) {
    await q(`
      CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        username TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'player',
        credits INTEGER NOT NULL DEFAULT 0,
        disabled INTEGER NOT NULL DEFAULT 0,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
      );
      CREATE UNIQUE INDEX IF NOT EXISTS users_username_lower_idx ON users (lower(username));
      CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id),
        expires_at BIGINT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS transactions (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id),
        delta INTEGER NOT NULL,
        balance_after INTEGER NOT NULL,
        reason TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
      );
      CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS blackjack_games (
        user_id INTEGER PRIMARY KEY REFERENCES users(id),
        bet INTEGER NOT NULL,
        deck TEXT NOT NULL,
        player_hand TEXT NOT NULL,
        dealer_hand TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
      );
    `);
  } else {
    sqlite.exec(`
      CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE COLLATE NOCASE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'player',
        credits INTEGER NOT NULL DEFAULT 0,
        disabled INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
      );
      CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id),
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS transactions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id),
        delta INTEGER NOT NULL,
        balance_after INTEGER NOT NULL,
        reason TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
      );
      CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS blackjack_games (
        user_id INTEGER PRIMARY KEY REFERENCES users(id),
        bet INTEGER NOT NULL,
        deck TEXT NOT NULL,
        player_hand TEXT NOT NULL,
        dealer_hand TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
      );
    `);
  }
}

// ---------- helpers ----------
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt:${salt}:${hash}`;
}
function verifyPassword(password, stored) {
  const parts = String(stored).split(':');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const hash = crypto.scryptSync(password, parts[1], 64);
  const expected = Buffer.from(parts[2], 'hex');
  return hash.length === expected.length && crypto.timingSafeEqual(hash, expected);
}
function randInt(maxExclusive) { return crypto.randomInt(maxExclusive); }

async function getUserById(id) {
  return one('SELECT id, username, role, credits, disabled, created_at FROM users WHERE id = ?', [id]);
}
// delta may be a number, or a function(currentBalance) -> delta (for "set").
// Returns the new balance, or null if the user is missing / it would go negative.
function adjustCredits(userId, delta, reason) {
  return creditMutex(() => withTx(async (exec) => {
    const row = await one('SELECT credits FROM users WHERE id = ? FOR UPDATE', [userId], exec);
    if (!row) return null;
    const d = typeof delta === 'function' ? delta(row.credits) : delta;
    const next = row.credits + d;
    if (next < 0) return null;
    await q('UPDATE users SET credits = ? WHERE id = ?', [next, userId], exec);
    await q('INSERT INTO transactions (user_id, delta, balance_after, reason) VALUES (?, ?, ?, ?)',
      [userId, d, next, reason], exec);
    return next;
  }));
}
function setCredits(userId, amount, reason) {
  return adjustCredits(userId, (current) => amount - current, reason);
}

// Seed / promote the admin from environment variables.
async function seedAdmin() {
  const username = process.env.ADMIN_USERNAME;
  const password = process.env.ADMIN_PASSWORD;
  if (!username || !password) {
    console.warn('[dixie-palace] ADMIN_USERNAME / ADMIN_PASSWORD not set — no admin seeded. See README.');
    return;
  }
  const existing = await one('SELECT id, role FROM users WHERE lower(username) = lower(?)', [username]);
  if (!existing) {
    await q("INSERT INTO users (username, password_hash, role, credits) VALUES (?, ?, 'admin', ?)",
      [username, hashPassword(password), await startingCredits()]);
    console.log(`[dixie-palace] Admin account created: ${username}`);
  } else if (existing.role !== 'admin') {
    await q("UPDATE users SET role = 'admin' WHERE id = ?", [existing.id]);
    console.log(`[dixie-palace] Existing user promoted to admin: ${username}`);
  }
}

// ---------- sessions ----------
async function createSession(res, userId, req) {
  const token = crypto.randomBytes(32).toString('hex');
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const expires = Date.now() + SESSION_DAYS * 24 * 60 * 60 * 1000;
  await q('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)', [tokenHash, userId, expires]);
  const secure = (req.headers['x-forwarded-proto'] === 'https') ? '; Secure' : '';
  res.setHeader('Set-Cookie',
    `dp_session=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${SESSION_DAYS * 24 * 60 * 60}${secure}`);
}
async function currentUser(req) {
  const cookie = req.headers.cookie || '';
  const match = cookie.match(/(?:^|;\s*)dp_session=([a-f0-9]+)/);
  if (!match) return null;
  const tokenHash = crypto.createHash('sha256').update(match[1]).digest('hex');
  const session = await one('SELECT user_id, expires_at FROM sessions WHERE token_hash = ?', [tokenHash]);
  if (!session) return null;
  if (Number(session.expires_at) < Date.now()) {
    await q('DELETE FROM sessions WHERE token_hash = ?', [tokenHash]);
    return null;
  }
  return (await getUserById(session.user_id)) || null;
}

// ---------- http plumbing ----------
function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (chunk) => { data += chunk; if (data.length > 100000) req.destroy(); });
    req.on('end', () => {
      if (!data) return resolve({});
      try { resolve(JSON.parse(data)); } catch (e) { reject(new Error('Invalid JSON')); }
    });
    req.on('error', reject);
  });
}
const loginAttempts = new Map(); // ip -> {count, resetAt}
function loginRateLimited(ip) {
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (!entry || entry.resetAt < now) { loginAttempts.set(ip, { count: 1, resetAt: now + 10 * 60 * 1000 }); return false; }
  entry.count += 1;
  return entry.count > 20;
}
function validBet(bet, user) {
  return Number.isInteger(bet) && bet >= 1 && bet <= MAX_BET && bet <= user.credits;
}
async function startingCredits() {
  const row = await one("SELECT value FROM settings WHERE key = 'starting_credits'");
  const v = row ? parseInt(row.value, 10) : NaN;
  return Number.isInteger(v) && v >= 0 ? v : STARTING_CREDITS;
}
function publicUser(u) {
  return { id: u.id, username: u.username, role: u.role, credits: u.credits, disabled: !!u.disabled };
}

// ---------- games ----------
const SLOT_SYMBOLS = [
  { symbol: '🍒', weight: 30, triple: 5 },
  { symbol: '🍋', weight: 25, triple: 8 },
  { symbol: '🔔', weight: 18, triple: 15 },
  { symbol: '⭐', weight: 12, triple: 25 },
  { symbol: '💎', weight: 9, triple: 50 },
  { symbol: '7️⃣', weight: 6, triple: 100 },
];
function spinReel() {
  const total = SLOT_SYMBOLS.reduce((s, x) => s + x.weight, 0);
  let roll = randInt(total);
  for (const s of SLOT_SYMBOLS) { if (roll < s.weight) return s; roll -= s.weight; }
  return SLOT_SYMBOLS[0];
}
async function playSlots(user, bet) {
  const reels = [spinReel(), spinReel(), spinReel()];
  let multiplier = 0;
  if (reels[0].symbol === reels[1].symbol && reels[1].symbol === reels[2].symbol) {
    multiplier = reels[0].triple;
  } else if (reels[0].symbol === reels[1].symbol || reels[1].symbol === reels[2].symbol || reels[0].symbol === reels[2].symbol) {
    multiplier = 2;
  }
  const payout = bet * multiplier;
  const balance = await adjustCredits(user.id, payout - bet, `slots bet ${bet} payout ${payout}`);
  return { reels: reels.map(r => r.symbol), multiplier, payout, balance };
}

const RED_NUMBERS = new Set([1,3,5,7,9,12,14,16,18,19,21,23,25,27,30,32,34,36]);
async function playRoulette(user, bet, choice) {
  // choice: {type:'red'|'black'|'even'|'odd'|'low'|'high'|'dozen'|'number', value?:number}
  const number = randInt(37); // European wheel 0-36
  const color = number === 0 ? 'green' : (RED_NUMBERS.has(number) ? 'red' : 'black');
  let multiplier = 0; // profit multiplier; payout = bet + bet*multiplier on a win
  switch (choice.type) {
    case 'red': if (color === 'red') multiplier = 1; break;
    case 'black': if (color === 'black') multiplier = 1; break;
    case 'even': if (number !== 0 && number % 2 === 0) multiplier = 1; break;
    case 'odd': if (number % 2 === 1) multiplier = 1; break;
    case 'low': if (number >= 1 && number <= 18) multiplier = 1; break;
    case 'high': if (number >= 19 && number <= 36) multiplier = 1; break;
    case 'dozen': if (number >= (choice.value - 1) * 12 + 1 && number <= choice.value * 12) multiplier = 2; break;
    case 'number': if (number === choice.value) multiplier = 35; break;
    default: return null;
  }
  const payout = multiplier > 0 ? bet + bet * multiplier : 0;
  const balance = await adjustCredits(user.id, payout - bet, `roulette bet ${bet} on ${choice.type}${choice.value !== undefined ? ' ' + choice.value : ''} -> ${number} payout ${payout}`);
  return { number, color, payout, balance };
}

// Blackjack
const SUITS = ['♠', '♥', '♦', '♣'];
const RANKS = ['A','2','3','4','5','6','7','8','9','10','J','Q','K'];
function newDeck() {
  const deck = [];
  for (const s of SUITS) for (const r of RANKS) deck.push({ rank: r, suit: s });
  for (let i = deck.length - 1; i > 0; i--) { const j = randInt(i + 1); [deck[i], deck[j]] = [deck[j], deck[i]]; }
  return deck;
}
function handValue(hand) {
  let total = 0, aces = 0;
  for (const c of hand) {
    if (c.rank === 'A') { total += 11; aces++; }
    else if (['K','Q','J'].includes(c.rank)) total += 10;
    else total += parseInt(c.rank, 10);
  }
  while (total > 21 && aces > 0) { total -= 10; aces--; }
  return total;
}
function bjView(game, revealDealer, extra) {
  return Object.assign({
    playerHand: game.playerHand,
    playerValue: handValue(game.playerHand),
    dealerHand: revealDealer ? game.dealerHand : [game.dealerHand[0], { rank: '?', suit: '?' }],
    dealerValue: revealDealer ? handValue(game.dealerHand) : null,
    bet: game.bet,
  }, extra || {});
}
async function bjFinish(user, game, outcome, payout) {
  await q('DELETE FROM blackjack_games WHERE user_id = ?', [user.id]);
  const balance = await adjustCredits(user.id, payout - game.bet, `blackjack bet ${game.bet} ${outcome} payout ${payout}`);
  return bjView(game, true, { finished: true, outcome, payout, balance });
}
async function bjDealerPlay(user, game) {
  while (handValue(game.dealerHand) < 17) game.dealerHand.push(game.deck.pop());
  const pv = handValue(game.playerHand), dv = handValue(game.dealerHand);
  if (dv > 21 || pv > dv) return await bjFinish(user, game, 'win', game.bet * 2);
  if (pv === dv) return await bjFinish(user, game, 'push', game.bet);
  return await bjFinish(user, game, 'lose', 0);
}
async function bjStart(user, bet) {
  const deck = newDeck();
  const game = { bet, deck, playerHand: [deck.pop(), deck.pop()], dealerHand: [deck.pop(), deck.pop()] };
  const pv = handValue(game.playerHand), dv = handValue(game.dealerHand);
  if (pv === 21 && dv === 21) return await bjFinish(user, game, 'push', bet);
  if (pv === 21) return await bjFinish(user, game, 'blackjack', bet + Math.floor(bet * 1.5));
  if (dv === 21) return await bjFinish(user, game, 'dealer-blackjack', 0);
  await q(`INSERT INTO blackjack_games (user_id, bet, deck, player_hand, dealer_hand) VALUES (?, ?, ?, ?, ?)
           ON CONFLICT (user_id) DO UPDATE SET bet = excluded.bet, deck = excluded.deck,
             player_hand = excluded.player_hand, dealer_hand = excluded.dealer_hand`,
    [user.id, bet, JSON.stringify(game.deck), JSON.stringify(game.playerHand), JSON.stringify(game.dealerHand)]);
  return bjView(game, false, { finished: false, balance: user.credits });
}
async function bjLoad(userId) {
  const row = await one('SELECT * FROM blackjack_games WHERE user_id = ?', [userId]);
  if (!row) return null;
  return { bet: row.bet, deck: JSON.parse(row.deck), playerHand: JSON.parse(row.player_hand), dealerHand: JSON.parse(row.dealer_hand) };
}
async function bjSave(userId, game) {
  await q('UPDATE blackjack_games SET bet = ?, deck = ?, player_hand = ?, dealer_hand = ? WHERE user_id = ?',
    [game.bet, JSON.stringify(game.deck), JSON.stringify(game.playerHand), JSON.stringify(game.dealerHand), userId]);
}

// ---------- routes ----------
const MIME = { '.html': 'text/html', '.css': 'text/css', '.js': 'text/javascript', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon' };
// The whole front page is built into this file, so the site needs no public folder.
const INDEX_HTML = Buffer.from(
'PCFET0NUWVBFIGh0bWw+CjxodG1sIGxhbmc9ImVuIj4KPGhlYWQ+CjxtZXRhIGNoYXJzZXQ9IlVURi04Ij4KPG1ldGEgbmFtZT0i\ndmlld3BvcnQiIGNvbnRlbnQ9IndpZHRoPWRldmljZS13aWR0aCwgaW5pdGlhbC1zY2FsZT0xLjAiPgo8dGl0bGU+VGhlIERpeGll\nIFBhbGFjZSDigJQgRW50ZXJ0YWlubWVudCBDYXNpbm88L3RpdGxlPgo8c3R5bGU+CiAgOnJvb3R7CiAgICAtLWdvbGQ6I2ZmZDM0\nZDstLWdvbGQyOiNmZmYzYjA7LS1uZW9uOiMyMmQzZWU7LS12aW9sZXQ6I2E4NTVmNzstLXBpbms6I2VjNDg5OTsKICAgIC0taW5r\nOiNmOGZhZmM7LS1tdXRlZDojYTViNGZjOy0tZ2xhc3M6cmdiYSgyNTUsMjU1LDI1NSwuMDYpOy0tbGluZTpyZ2JhKDE0OCwxNjMs\nMjU1LC4yOCk7CiAgICAtLXJlZDojZTExZDQ4Oy0tZmVsdDojMDQ3ODU3Oy0tZmVsdDI6IzAyMmMyMjsKICB9CiAgKntib3gtc2l6\naW5nOmJvcmRlci1ib3g7LXdlYmtpdC10YXAtaGlnaGxpZ2h0LWNvbG9yOnRyYW5zcGFyZW50fQogIGh0bWx7c2Nyb2xsLWJlaGF2\naW9yOnNtb290aH0KICBib2R5e21hcmdpbjowO2ZvbnQtZmFtaWx5OidTZWdvZSBVSScsc3lzdGVtLXVpLC1hcHBsZS1zeXN0ZW0s\nUm9ib3RvLEhlbHZldGljYSxBcmlhbCxzYW5zLXNlcmlmO2NvbG9yOnZhcigtLWluayk7CiAgICBtaW4taGVpZ2h0OjEwMHZoO292\nZXJmbG93LXg6aGlkZGVuO2JhY2tncm91bmQ6IzAzMDcxMn0KICAvKiBBbmltYXRlZCBhdXJvcmEgKyBncmlkIGZsb29yIGJhY2tn\ncm91bmQgKi8KICAuYmd7cG9zaXRpb246Zml4ZWQ7aW5zZXQ6MDt6LWluZGV4Oi0zO2JhY2tncm91bmQ6CiAgICByYWRpYWwtZ3Jh\nZGllbnQoOTAwcHggNTAwcHggYXQgMTUlIC0xMCUscmdiYSgxNjgsODUsMjQ3LC40NSksdHJhbnNwYXJlbnQgNjAlKSwKICAgIHJh\nZGlhbC1ncmFkaWVudCg5MDBweCA1MjBweCBhdCA5MCUgMCUscmdiYSgzNCwyMTEsMjM4LC4zOCksdHJhbnNwYXJlbnQgNjAlKSwK\nICAgIHJhZGlhbC1ncmFkaWVudCg3MDBweCA1MDBweCBhdCA1MCUgMTE1JSxyZ2JhKDIzNiw3MiwxNTMsLjMwKSx0cmFuc3BhcmVu\ndCA2MCUpLAogICAgbGluZWFyLWdyYWRpZW50KDE4MGRlZywjMDcwYjFmLCMwMzA3MTIgNzAlKX0KICAuYmc6OmFmdGVye2NvbnRl\nbnQ6IiI7cG9zaXRpb246YWJzb2x1dGU7aW5zZXQ6YXV0byAtMjAlIC0xMiUgLTIwJTtoZWlnaHQ6NDYlOwogICAgYmFja2dyb3Vu\nZDpsaW5lYXItZ3JhZGllbnQodHJhbnNwYXJlbnQscmdiYSgzNCwyMTEsMjM4LC4xNCkpLAogICAgICByZXBlYXRpbmctbGluZWFy\nLWdyYWRpZW50KDkwZGVnLHJnYmEoMzQsMjExLDIzOCwuMjIpIDAgMXB4LHRyYW5zcGFyZW50IDFweCA1NnB4KSwKICAgICAgcmVw\nZWF0aW5nLWxpbmVhci1ncmFkaWVudCgwZGVnLHJnYmEoMTY4LDg1LDI0NywuMjIpIDAgMXB4LHRyYW5zcGFyZW50IDFweCA0MHB4\nKTsKICAgIHRyYW5zZm9ybTpwZXJzcGVjdGl2ZSg0MjBweCkgcm90YXRlWCg2NGRlZyk7dHJhbnNmb3JtLW9yaWdpbjpib3R0b207\nCiAgICBhbmltYXRpb246Zmxvb3JTY3JvbGwgMy4ycyBsaW5lYXIgaW5maW5pdGV9CiAgQGtleWZyYW1lcyBmbG9vclNjcm9sbHt0\nb3tiYWNrZ3JvdW5kLXBvc2l0aW9uOjAgMCwwIDAsMCA0MHB4fX0KICAjcGFydGljbGVze3Bvc2l0aW9uOmZpeGVkO2luc2V0OjA7\nei1pbmRleDotMjtwb2ludGVyLWV2ZW50czpub25lfQogIGhlYWRlcnt0ZXh0LWFsaWduOmNlbnRlcjtwYWRkaW5nOjMwcHggMTZw\neCA0cHg7cGVyc3BlY3RpdmU6ODAwcHh9CiAgLmxvZ297bWFyZ2luOjA7Zm9udC1zaXplOmNsYW1wKDM2cHgsOXZ3LDY0cHgpO2Zv\nbnQtd2VpZ2h0OjkwMDtsZXR0ZXItc3BhY2luZzoycHg7bGluZS1oZWlnaHQ6MS4wNTsKICAgIGJhY2tncm91bmQ6bGluZWFyLWdy\nYWRpZW50KDkyZGVnLCNmZmY3Y2MsI2ZmZDM0ZCAzMCUsI2ZmOWQwMCA0OCUsI2ZmZjNiMCA2MiUsIzIyZDNlZSAxMDUlKTsKICAg\nIGJhY2tncm91bmQtc2l6ZToyMjAlIDEwMCU7LXdlYmtpdC1iYWNrZ3JvdW5kLWNsaXA6dGV4dDtiYWNrZ3JvdW5kLWNsaXA6dGV4\ndDtjb2xvcjp0cmFuc3BhcmVudDsKICAgIGZpbHRlcjpkcm9wLXNoYWRvdygwIDNweCAwIHJnYmEoMTIwLDUzLDE1LC45KSkgZHJv\ncC1zaGFkb3coMCAxMHB4IDI2cHggcmdiYSgyNTUsMTgwLDAsLjM1KSk7CiAgICBhbmltYXRpb246c2hpbmUgNXMgZWFzZS1pbi1v\ndXQgaW5maW5pdGU7dHJhbnNmb3JtOnJvdGF0ZVgoOGRlZyl9CiAgQGtleWZyYW1lcyBzaGluZXswJSwxMDAle2JhY2tncm91bmQt\ncG9zaXRpb246MCUgNTAlfTUwJXtiYWNrZ3JvdW5kLXBvc2l0aW9uOjEwMCUgNTAlfX0KICAudGFnbGluZXttYXJnaW4tdG9wOjZw\neDtsZXR0ZXItc3BhY2luZzo1cHg7dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlO2ZvbnQtc2l6ZToxMnB4O2NvbG9yOnZhcigtLW5l\nb24pOwogICAgdGV4dC1zaGFkb3c6MCAwIDE0cHggcmdiYSgzNCwyMTEsMjM4LC45KX0KICAuZGlzY2xhaW1lcnttYXgtd2lkdGg6\nNzYwcHg7bWFyZ2luOjE2cHggYXV0byA0cHg7cGFkZGluZzoxMXB4IDE2cHg7Ym9yZGVyLXJhZGl1czoxNHB4O2ZvbnQtc2l6ZTox\nMy41cHg7dGV4dC1hbGlnbjpjZW50ZXI7CiAgICBiYWNrZ3JvdW5kOnZhcigtLWdsYXNzKTtib3JkZXI6MXB4IHNvbGlkIHZhcigt\nLWxpbmUpO2JhY2tkcm9wLWZpbHRlcjpibHVyKDEycHgpOwogICAgYm94LXNoYWRvdzppbnNldCAwIDFweCAwIHJnYmEoMjU1LDI1\nNSwyNTUsLjE0KSwwIDE0cHggMzRweCByZ2JhKDAsMCwwLC40NSl9CiAgbWFpbnttYXgtd2lkdGg6OTAwcHg7bWFyZ2luOjAgYXV0\nbztwYWRkaW5nOjE0cHggMTRweCA4cHh9CiAgLnBhbmVse3Bvc2l0aW9uOnJlbGF0aXZlO2JhY2tncm91bmQ6bGluZWFyLWdyYWRp\nZW50KDE2MGRlZyxyZ2JhKDI1NSwyNTUsMjU1LC4wOSkscmdiYSgyNTUsMjU1LDI1NSwuMDMpIDU1JSk7CiAgICBib3JkZXI6MXB4\nIHNvbGlkIHZhcigtLWxpbmUpO2JvcmRlci1yYWRpdXM6MjJweDtwYWRkaW5nOjIwcHg7bWFyZ2luLWJvdHRvbToxOHB4O2JhY2tk\ncm9wLWZpbHRlcjpibHVyKDE0cHgpOwogICAgYm94LXNoYWRvdzppbnNldCAwIDFweCAwIHJnYmEoMjU1LDI1NSwyNTUsLjE2KSww\nIDI0cHggNTBweCByZ2JhKDAsMCwwLC41NSl9CiAgLmhpZGRlbntkaXNwbGF5Om5vbmUhaW1wb3J0YW50fQogIGgye21hcmdpbi10\nb3A6MDtsZXR0ZXItc3BhY2luZzouNXB4fQogIGxhYmVse2Rpc3BsYXk6YmxvY2s7bWFyZ2luOjEwcHggMCA1cHg7Zm9udC1zaXpl\nOjEzcHg7bGV0dGVyLXNwYWNpbmc6LjZweDt0ZXh0LXRyYW5zZm9ybTp1cHBlcmNhc2U7Y29sb3I6dmFyKC0tbXV0ZWQpfQogIGlu\ncHV0LHNlbGVjdHt3aWR0aDoxMDAlO3BhZGRpbmc6MTJweDtib3JkZXItcmFkaXVzOjEycHg7Ym9yZGVyOjFweCBzb2xpZCB2YXIo\nLS1saW5lKTsKICAgIGJhY2tncm91bmQ6cmdiYSgyLDYsMjMsLjcyKTtjb2xvcjp2YXIoLS1pbmspO2ZvbnQtc2l6ZToxNnB4O291\ndGxpbmU6bm9uZTt0cmFuc2l0aW9uOi4yc30KICBpbnB1dDpmb2N1cyxzZWxlY3Q6Zm9jdXN7Ym9yZGVyLWNvbG9yOnZhcigtLW5l\nb24pO2JveC1zaGFkb3c6MCAwIDAgM3B4IHJnYmEoMzQsMjExLDIzOCwuMjUpLDAgMCAxOHB4IHJnYmEoMzQsMjExLDIzOCwuMzUp\nfQogIGJ1dHRvbntjdXJzb3I6cG9pbnRlcjtib3JkZXI6bm9uZTtib3JkZXItcmFkaXVzOjEzcHg7cGFkZGluZzoxM3B4IDIwcHg7\nZm9udC1zaXplOjE2cHg7Zm9udC13ZWlnaHQ6ODAwO2xldHRlci1zcGFjaW5nOi40cHg7CiAgICBmb250LWZhbWlseTppbmhlcml0\nO2NvbG9yOiMxYzEwMDU7bWFyZ2luLXRvcDoxMnB4O3Bvc2l0aW9uOnJlbGF0aXZlOwogICAgYmFja2dyb3VuZDpsaW5lYXItZ3Jh\nZGllbnQoMTgwZGVnLCNmZmYzYjAsI2ZmZDM0ZCA0NSUsI2Y1OWUwYik7CiAgICBib3gtc2hhZG93OjAgNnB4IDAgIzkyNDAwZSww\nIDE0cHggMjZweCByZ2JhKDI0NSwxNTgsMTEsLjM1KSxpbnNldCAwIDFweCAwICNmZmY7CiAgICB0cmFuc2l0aW9uOnRyYW5zZm9y\nbSAuMDhzLGZpbHRlciAuMTVzLGJveC1zaGFkb3cgLjA4c30KICBidXR0b246aG92ZXJ7ZmlsdGVyOmJyaWdodG5lc3MoMS4wNyl9\nCiAgYnV0dG9uOmFjdGl2ZXt0cmFuc2Zvcm06dHJhbnNsYXRlWSg0cHgpO2JveC1zaGFkb3c6MCAycHggMCAjOTI0MDBlLDAgOHB4\nIDE2cHggcmdiYSgyNDUsMTU4LDExLC4zKSxpbnNldCAwIDFweCAwICNmZmZ9CiAgYnV0dG9uOmRpc2FibGVke29wYWNpdHk6LjQ1\nO2N1cnNvcjpub3QtYWxsb3dlZDt0cmFuc2Zvcm06bm9uZX0KICBidXR0b24uZ2hvc3R7YmFja2dyb3VuZDpyZ2JhKDM0LDIxMSwy\nMzgsLjA4KTtjb2xvcjp2YXIoLS1uZW9uKTtib3JkZXI6MXB4IHNvbGlkIHJnYmEoMzQsMjExLDIzOCwuNTUpOwogICAgYm94LXNo\nYWRvdzowIDAgMTZweCByZ2JhKDM0LDIxMSwyMzgsLjE4KSxpbnNldCAwIDAgMTRweCByZ2JhKDM0LDIxMSwyMzgsLjEyKX0KICBi\ndXR0b24uZGFuZ2Vye2JhY2tncm91bmQ6bGluZWFyLWdyYWRpZW50KDE4MGRlZywjZmI3MTg1LCNlMTFkNDgpO2NvbG9yOiNmZmY7\nYm94LXNoYWRvdzowIDZweCAwICM4ODEzMzcsMCAxNHB4IDI2cHggcmdiYSgyMjUsMjksNzIsLjM1KX0KICAucm93e2Rpc3BsYXk6\nZmxleDtnYXA6MTJweDtmbGV4LXdyYXA6d3JhcDthbGlnbi1pdGVtczplbmR9LnJvdz4qe2ZsZXg6MTttaW4td2lkdGg6MTMwcHh9\nCiAgLmVycm9ye2NvbG9yOiNmZGE0YWY7bWluLWhlaWdodDoyMHB4O21hcmdpbi10b3A6OHB4fQogIC5iYWxhbmNlYmFye2Rpc3Bs\nYXk6ZmxleDtqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2VlbjthbGlnbi1pdGVtczpjZW50ZXI7ZmxleC13cmFwOndyYXA7Z2Fw\nOjEwcHh9CiAgLmJhbGFuY2V7Zm9udC1zaXplOjM0cHg7Zm9udC13ZWlnaHQ6OTAwO2NvbG9yOnZhcigtLWdvbGQyKTt0ZXh0LXNo\nYWRvdzowIDAgMjJweCByZ2JhKDI1NSwyMTEsNzcsLjY1KX0KICAuYmFsYW5jZSBzbWFsbHtkaXNwbGF5OmJsb2NrO2ZvbnQtc2l6\nZToxMXB4O2xldHRlci1zcGFjaW5nOjEuNXB4O3RleHQtdHJhbnNmb3JtOnVwcGVyY2FzZTtjb2xvcjp2YXIoLS1tdXRlZCk7Zm9u\ndC13ZWlnaHQ6NjAwO3RleHQtc2hhZG93Om5vbmV9CiAgbmF2LnRhYnN7ZGlzcGxheTpmbGV4O2dhcDo4cHg7ZmxleC13cmFwOndy\nYXA7bWFyZ2luOjRweCAwIDE0cHg7cGVyc3BlY3RpdmU6NzAwcHh9CiAgbmF2LnRhYnMgYnV0dG9ue2ZsZXg6MTttaW4td2lkdGg6\nOTZweDttYXJnaW46MDtwYWRkaW5nOjEzcHggNnB4O2ZvbnQtc2l6ZToxNC41cHg7Y29sb3I6I2M3ZDJmZTsKICAgIGJhY2tncm91\nbmQ6bGluZWFyLWdyYWRpZW50KDE4MGRlZyxyZ2JhKDk5LDEwMiwyNDEsLjI4KSxyZ2JhKDMwLDI3LDc1LC41NSkpO2JvcmRlcjox\ncHggc29saWQgdmFyKC0tbGluZSk7CiAgICBib3gtc2hhZG93Omluc2V0IDAgMXB4IDAgcmdiYSgyNTUsMjU1LDI1NSwuMTgpLDAg\nMTBweCAyMnB4IHJnYmEoMCwwLDAsLjQpO3RyYW5zZm9ybTpyb3RhdGVYKDEwZGVnKX0KICBuYXYudGFicyBidXR0b24uYWN0aXZl\ne2NvbG9yOiMxYzEwMDU7YmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoMTgwZGVnLCNmZmYzYjAsI2ZmZDM0ZCA1MCUsI2Y1OWUw\nYik7CiAgICBib3gtc2hhZG93OjAgMCAyNnB4IHJnYmEoMjU1LDIxMSw3NywuNTUpLGluc2V0IDAgMXB4IDAgI2ZmZjt0cmFuc2Zv\ncm06cm90YXRlWCgwKSB0cmFuc2xhdGVZKC0ycHgpfQogIC5yZXN1bHR7Zm9udC1zaXplOjIwcHg7Zm9udC13ZWlnaHQ6NzAwO21p\nbi1oZWlnaHQ6MzBweDttYXJnaW46MTJweCAwO2NvbG9yOnZhcigtLWdvbGQyKTsKICAgIHRleHQtc2hhZG93OjAgMCAxNnB4IHJn\nYmEoMjU1LDIxMSw3NywuNSk7dGV4dC1hbGlnbjpjZW50ZXJ9CiAgLnJlc3VsdC53aW57YW5pbWF0aW9uOndpblB1bHNlIC41NXMg\nZWFzZS1pbi1vdXQgM30KICBAa2V5ZnJhbWVzIHdpblB1bHNlezUwJXt0cmFuc2Zvcm06c2NhbGUoMS4xMil9fQogIC5zbWFsbHtm\nb250LXNpemU6MTNweDtjb2xvcjojYjZjMmY1fQogIC5xdWlja2JldHN7ZGlzcGxheTpmbGV4O2dhcDo4cHg7anVzdGlmeS1jb250\nZW50OmNlbnRlcjttYXJnaW4tdG9wOjEwcHg7ZmxleC13cmFwOndyYXB9CiAgLmNoaXBidG57bWFyZ2luOjA7d2lkdGg6NTJweDto\nZWlnaHQ6NTJweDtib3JkZXItcmFkaXVzOjUwJTtwYWRkaW5nOjA7Zm9udC1zaXplOjEzcHg7Y29sb3I6I2ZmZjsKICAgIGJvcmRl\ncjo0cHggZGFzaGVkIHJnYmEoMjU1LDI1NSwyNTUsLjg1KTtib3gtc2hhZG93OjAgNnB4IDE0cHggcmdiYSgwLDAsMCwuNSksaW5z\nZXQgMCAwIDAgM3B4IHJnYmEoMCwwLDAsLjI1KX0KICAuY2hpcGJ0bjphY3RpdmV7dHJhbnNmb3JtOnRyYW5zbGF0ZVkoM3B4KSBz\nY2FsZSguOTYpfQogIC5jaGlwLTF7YmFja2dyb3VuZDpyYWRpYWwtZ3JhZGllbnQoY2lyY2xlIGF0IDM1JSAzMCUsI2Y4NzE3MSwj\nYjkxYzFjKX0KICAuY2hpcC01e2JhY2tncm91bmQ6cmFkaWFsLWdyYWRpZW50KGNpcmNsZSBhdCAzNSUgMzAlLCM2MGE1ZmEsIzFk\nNGVkOCl9CiAgLmNoaXAtMjV7YmFja2dyb3VuZDpyYWRpYWwtZ3JhZGllbnQoY2lyY2xlIGF0IDM1JSAzMCUsIzRhZGU4MCwjMTU4\nMDNkKX0KICAuY2hpcC0xMDB7YmFja2dyb3VuZDpyYWRpYWwtZ3JhZGllbnQoY2lyY2xlIGF0IDM1JSAzMCUsI2MwODRmYywjN2Uy\nMmNlKX0KICB0YWJsZXt3aWR0aDoxMDAlO2JvcmRlci1jb2xsYXBzZTpjb2xsYXBzZTtmb250LXNpemU6MTRweH0KICB0aCx0ZHtw\nYWRkaW5nOjlweCA4cHg7Ym9yZGVyLWJvdHRvbToxcHggc29saWQgcmdiYSgxNDgsMTYzLDI1NSwuMTgpO3RleHQtYWxpZ246bGVm\ndDt2ZXJ0aWNhbC1hbGlnbjptaWRkbGV9CiAgdGh7Y29sb3I6dmFyKC0tbmVvbik7bGV0dGVyLXNwYWNpbmc6LjhweDt0ZXh0LXRy\nYW5zZm9ybTp1cHBlcmNhc2U7Zm9udC1zaXplOjEycHh9CiAgdGQgYnV0dG9ue3BhZGRpbmc6OHB4IDExcHg7Zm9udC1zaXplOjEz\ncHg7bWFyZ2luOjJweH0KICB0ZCBpbnB1dHt3aWR0aDo5MnB4O3BhZGRpbmc6OHB4O2ZvbnQtc2l6ZToxNHB4O2Rpc3BsYXk6aW5s\naW5lLWJsb2NrfQogIGZvb3Rlcnt0ZXh0LWFsaWduOmNlbnRlcjtwYWRkaW5nOjE4cHggMTZweCAzMHB4O2ZvbnQtc2l6ZToxM3B4\nO2NvbG9yOiM4ZWEwZTh9CgogIC8qIC0tLS0tLS0tLS0gU0xPVFM6IDNEIGNhYmluZXQgLS0tLS0tLS0tLSAqLwogIC5zdGFnZXtw\nZXJzcGVjdGl2ZToxMTAwcHh9CiAgLmNhYmluZXR7bWF4LXdpZHRoOjU2MHB4O21hcmdpbjo2cHggYXV0bztwYWRkaW5nOjE4cHgg\nMThweCAyMHB4O2JvcmRlci1yYWRpdXM6MjhweDtwb3NpdGlvbjpyZWxhdGl2ZTsKICAgIGJhY2tncm91bmQ6bGluZWFyLWdyYWRp\nZW50KDE2NWRlZywjMzEyZTgxLCMxZTFiNGIgNDUlLCMwZjBhMmUpOwogICAgYm9yZGVyOjJweCBzb2xpZCByZ2JhKDI1NSwyMTEs\nNzcsLjU1KTsKICAgIGJveC1zaGFkb3c6MCAzNHB4IDYwcHggcmdiYSgwLDAsMCwuNjUpLDAgMCA0NHB4IHJnYmEoMTY4LDg1LDI0\nNywuMzUpLAogICAgICBpbnNldCAwIDJweCAwIHJnYmEoMjU1LDI1NSwyNTUsLjI1KSxpbnNldCAwIC0xOHB4IDM0cHggcmdiYSgw\nLDAsMCwuNTUpOwogICAgdHJhbnNmb3JtOnJvdGF0ZVgoNGRlZyk7dHJhbnNmb3JtLXN0eWxlOnByZXNlcnZlLTNkO3RyYW5zaXRp\nb246Ym94LXNoYWRvdyAuM3N9CiAgLmNhYmluZXQ6OmJlZm9yZXtjb250ZW50OiIiO3Bvc2l0aW9uOmFic29sdXRlO2luc2V0Oi0x\nNHB4O2JvcmRlci1yYWRpdXM6MzZweDt6LWluZGV4Oi0xOwogICAgYmFja2dyb3VuZDpjb25pYy1ncmFkaWVudChmcm9tIHZhcigt\nLWEsMGRlZyksI2ZmZDM0ZCwjZWM0ODk5LCMyMmQzZWUsI2E4NTVmNywjZmZkMzRkKTsKICAgIGZpbHRlcjpibHVyKDIycHgpO29w\nYWNpdHk6LjQ1O2FuaW1hdGlvbjpzcGluR2xvdyA3cyBsaW5lYXIgaW5maW5pdGV9CiAgQHByb3BlcnR5IC0tYXtzeW50YXg6Jzxh\nbmdsZT4nO2luaXRpYWwtdmFsdWU6MGRlZztpbmhlcml0czpmYWxzZX0KICBAa2V5ZnJhbWVzIHNwaW5HbG93e3Rvey0tYTozNjBk\nZWd9fQogIC5jYWJpbmV0Lndpbntib3gtc2hhZG93OjAgMzRweCA2MHB4IHJnYmEoMCwwLDAsLjY1KSwwIDAgODBweCByZ2JhKDI1\nNSwyMTEsNzcsLjk1KSwKICAgIGluc2V0IDAgMnB4IDAgcmdiYSgyNTUsMjU1LDI1NSwuMzUpLGluc2V0IDAgLTE4cHggMzRweCBy\nZ2JhKDAsMCwwLC41KX0KICAubWFycXVlZXtkaXNwbGF5OmZsZXg7anVzdGlmeS1jb250ZW50OnNwYWNlLWJldHdlZW47cGFkZGlu\nZzowIDRweCAxMnB4fQogIC5idWxie3dpZHRoOjEzcHg7aGVpZ2h0OjEzcHg7Ym9yZGVyLXJhZGl1czo1MCU7YmFja2dyb3VuZDoj\nZmVmMDhhOwogICAgYm94LXNoYWRvdzowIDAgMTJweCAzcHggcmdiYSgyNTQsMjQwLDEzOCwuODUpO2FuaW1hdGlvbjpjaGFzZSAu\nN3Mgc3RlcHMoMSkgaW5maW5pdGV9CiAgLmJ1bGI6bnRoLWNoaWxkKGV2ZW4pe2FuaW1hdGlvbi1kZWxheTouMzVzO2JhY2tncm91\nbmQ6IzY3ZThmOTtib3gtc2hhZG93OjAgMCAxMnB4IDNweCByZ2JhKDEwMywyMzIsMjQ5LC44KX0KICBAa2V5ZnJhbWVzIGNoYXNl\nezUwJXtvcGFjaXR5Oi4yNTtib3gtc2hhZG93Om5vbmV9fQogIC5yZWVsYmFua3tkaXNwbGF5OmZsZXg7anVzdGlmeS1jb250ZW50\nOmNlbnRlcjtnYXA6MTJweDtwYWRkaW5nOjE2cHg7Ym9yZGVyLXJhZGl1czoyMHB4O3Bvc2l0aW9uOnJlbGF0aXZlOwogICAgYmFj\na2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoMTgwZGVnLCMwMjA2MTcsIzExMTgyNyA1MCUsIzAyMDYxNyk7CiAgICBib3gtc2hhZG93\nOmluc2V0IDAgMTRweCAyOHB4IHJnYmEoMCwwLDAsLjkpLGluc2V0IDAgLTE0cHggMjhweCByZ2JhKDAsMCwwLC45KSwwIDFweCAw\nIHJnYmEoMjU1LDI1NSwyNTUsLjE1KX0KICAucmVlbGJhbms6OmFmdGVye2NvbnRlbnQ6IiI7cG9zaXRpb246YWJzb2x1dGU7bGVm\ndDo4cHg7cmlnaHQ6OHB4O3RvcDo1MCU7aGVpZ2h0OjJweDt0cmFuc2Zvcm06dHJhbnNsYXRlWSgtNTAlKTsKICAgIGJhY2tncm91\nbmQ6bGluZWFyLWdyYWRpZW50KDkwZGVnLHRyYW5zcGFyZW50LHJnYmEoMjU1LDIxMSw3NywuOSksdHJhbnNwYXJlbnQpOwogICAg\nYm94LXNoYWRvdzowIDAgMTRweCByZ2JhKDI1NSwyMTEsNzcsLjkpO3BvaW50ZXItZXZlbnRzOm5vbmV9CiAgLnJlZWx7d2lkdGg6\nMTA0cHg7aGVpZ2h0OjEyOHB4O2JvcmRlci1yYWRpdXM6MTZweDtvdmVyZmxvdzpoaWRkZW47cG9zaXRpb246cmVsYXRpdmU7Zmxl\neDpub25lOwogICAgYmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoMTgwZGVnLCNjYmQ1ZTEsI2ZmZmZmZiAyOCUsI2ZmZmZmZiA3\nMiUsIzk0YTNiOCk7CiAgICBib3gtc2hhZG93Omluc2V0IDAgMjJweCAyNnB4IHJnYmEoMTUsMjMsNDIsLjU1KSxpbnNldCAwIC0y\nMnB4IDI2cHggcmdiYSgxNSwyMyw0MiwuNTUpLAogICAgICBpbnNldCA2cHggMCAxNHB4IHJnYmEoMTUsMjMsNDIsLjMpLGluc2V0\nIC02cHggMCAxNHB4IHJnYmEoMTUsMjMsNDIsLjMpLDAgMTBweCAyMnB4IHJnYmEoMCwwLDAsLjU1KX0KICAucmVlbC1zdHJpcHt3\naWxsLWNoYW5nZTp0cmFuc2Zvcm19CiAgLnJlZWwtc3RyaXAgc3BhbntkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2p1\nc3RpZnktY29udGVudDpjZW50ZXI7aGVpZ2h0OjEyOHB4O2ZvbnQtc2l6ZTo2MnB4OwogICAgZmlsdGVyOmRyb3Atc2hhZG93KDAg\nNnB4IDZweCByZ2JhKDAsMCwwLC4zNSkpfQogIC5yZWVsLnNwaW5uaW5nIC5yZWVsLXN0cmlwIHNwYW57ZmlsdGVyOmJsdXIoM3B4\nKSBkcm9wLXNoYWRvdygwIDZweCA2cHggcmdiYSgwLDAsMCwuMykpfQogIC5yZWVsLmxhbmR7YW5pbWF0aW9uOmxhbmQgLjQ1cyBj\ndWJpYy1iZXppZXIoLjIsMi4yLC40LDEpfQogIEBrZXlmcmFtZXMgbGFuZHswJXt0cmFuc2Zvcm06dHJhbnNsYXRlWSgtMTBweCkg\nc2NhbGUoMS4wNCl9NjAle3RyYW5zZm9ybTp0cmFuc2xhdGVZKDRweCl9MTAwJXt0cmFuc2Zvcm06bm9uZX19CiAgLnJlZWwgLmds\nYXNze3Bvc2l0aW9uOmFic29sdXRlO2luc2V0OjA7cG9pbnRlci1ldmVudHM6bm9uZTsKICAgIGJhY2tncm91bmQ6bGluZWFyLWdy\nYWRpZW50KDExNWRlZyxyZ2JhKDI1NSwyNTUsMjU1LC41KSx0cmFuc3BhcmVudCA0MiUpfQogIC5wYXl0YWJsZXtmb250LXNpemU6\nMTMuNXB4O2NvbG9yOiNjN2QyZmU7dGV4dC1hbGlnbjpjZW50ZXI7bWFyZ2luOjE0cHggYXV0byAycHg7bGluZS1oZWlnaHQ6MS43\nfQogIC5zcGluYnRue2ZvbnQtc2l6ZToyMnB4O3BhZGRpbmc6MTZweCAzNHB4O2JvcmRlci1yYWRpdXM6OTk5cHg7bGV0dGVyLXNw\nYWNpbmc6M3B4O3dpZHRoOjEwMCV9CiAgLmNvbmZldHRpe3Bvc2l0aW9uOmFic29sdXRlO3dpZHRoOjlweDtoZWlnaHQ6MTRweDti\nb3JkZXItcmFkaXVzOjJweDtwb2ludGVyLWV2ZW50czpub25lO3otaW5kZXg6NX0KCiAgLyogLS0tLS0tLS0tLSBCTEFDS0pBQ0s6\nIHBlcnNwZWN0aXZlIHRhYmxlIC0tLS0tLS0tLS0gKi8KICAuYmp0YWJsZXtwb3NpdGlvbjpyZWxhdGl2ZTttYXgtd2lkdGg6Njgw\ncHg7bWFyZ2luOjEwcHggYXV0bztwYWRkaW5nOjM0cHggMThweCAyNnB4O3RleHQtYWxpZ246Y2VudGVyOwogICAgYm9yZGVyLXJh\nZGl1czo1MCUgLyA0MiU7CiAgICBiYWNrZ3JvdW5kOnJhZGlhbC1ncmFkaWVudChlbGxpcHNlIGF0IDUwJSAzOCUsIzEwYjk4MSwj\nMDQ3ODU3IDUyJSx2YXIoLS1mZWx0MikgOTIlKTsKICAgIGJvcmRlcjoxNHB4IHNvbGlkICMzYjIzMTQ7b3V0bGluZTozcHggc29s\naWQgcmdiYSgyNTUsMjExLDc3LC42NSk7b3V0bGluZS1vZmZzZXQ6LTI0cHg7CiAgICBib3gtc2hhZG93OjAgNDJweCA2MHB4IHJn\nYmEoMCwwLDAsLjY1KSxpbnNldCAwIDAgNzBweCByZ2JhKDAsMCwwLC41NSksaW5zZXQgMCAxOHB4IDMwcHggcmdiYSgyNTUsMjU1\nLDI1NSwuMTQpOwogICAgdHJhbnNmb3JtOnBlcnNwZWN0aXZlKDk1MHB4KSByb3RhdGVYKDEzZGVnKTt0cmFuc2Zvcm0tc3R5bGU6\ncHJlc2VydmUtM2R9CiAgLmJqdGFibGU6OmJlZm9yZXtjb250ZW50OiJCTEFDS0pBQ0sgUEFZUyAzIFRPIDIiO3Bvc2l0aW9uOmFi\nc29sdXRlO2luc2V0OjA7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyOwogICAg\nZm9udC13ZWlnaHQ6OTAwO2xldHRlci1zcGFjaW5nOjRweDtmb250LXNpemU6Y2xhbXAoMTNweCwzLjR2dywyMHB4KTtjb2xvcjpy\nZ2JhKDI1NSwyNDMsMTc2LC4zMCk7cG9pbnRlci1ldmVudHM6bm9uZX0KICAuaGFuZGxhYmVse2xldHRlci1zcGFjaW5nOjIuNXB4\nO3RleHQtdHJhbnNmb3JtOnVwcGVyY2FzZTtmb250LXNpemU6MTIuNXB4O2ZvbnQtd2VpZ2h0OjgwMDtjb2xvcjojZDFmYWU1Owog\nICAgdGV4dC1zaGFkb3c6MCAycHggOHB4IHJnYmEoMCwwLDAsLjcpO3Bvc2l0aW9uOnJlbGF0aXZlO3otaW5kZXg6Mn0KICAuaGFu\nZGxhYmVsIC52YWx7ZGlzcGxheTppbmxpbmUtYmxvY2s7bWluLXdpZHRoOjM0cHg7cGFkZGluZzoycHggOHB4O2JvcmRlci1yYWRp\ndXM6OTk5cHg7YmFja2dyb3VuZDpyZ2JhKDIsNiwyMywuNzUpOwogICAgYm9yZGVyOjFweCBzb2xpZCByZ2JhKDI1NSwyMTEsNzcs\nLjcpO2NvbG9yOnZhcigtLWdvbGQyKTtsZXR0ZXItc3BhY2luZzowfQogIC5jYXJkc3tkaXNwbGF5OmZsZXg7anVzdGlmeS1jb250\nZW50OmNlbnRlcjtnYXA6MTBweDtmbGV4LXdyYXA6d3JhcDttYXJnaW46MTJweCAwIDE2cHg7bWluLWhlaWdodDoxMDRweDsKICAg\nIHBlcnNwZWN0aXZlOjgwMHB4O3Bvc2l0aW9uOnJlbGF0aXZlO3otaW5kZXg6Mn0KICAucGNhcmR7d2lkdGg6NzJweDtoZWlnaHQ6\nMTAycHg7Ym9yZGVyLXJhZGl1czoxMHB4O3Bvc2l0aW9uOnJlbGF0aXZlO2ZsZXg6bm9uZTtjb2xvcjojMGYxNzJhOwogICAgYmFj\na2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoMTUwZGVnLCNmZmZmZmYsI2UyZThmMCk7CiAgICBib3gtc2hhZG93OjAgMTZweCAyNHB4\nIHJnYmEoMCwwLDAsLjUpLGluc2V0IDAgMCAwIDFweCByZ2JhKDE1LDIzLDQyLC4xNSk7CiAgICB0cmFuc2Zvcm06cm90YXRlKHZh\ncigtLXRpbHQsMGRlZykpO2FuaW1hdGlvbjpkZWFsIC41NXMgY3ViaWMtYmV6aWVyKC4yLDEuNCwuNCwxKSBib3RofQogIEBrZXlm\ncmFtZXMgZGVhbHtmcm9te29wYWNpdHk6MDt0cmFuc2Zvcm06dHJhbnNsYXRlKDcwcHgsLTkwcHgpIHJvdGF0ZVkoODhkZWcpIHJv\ndGF0ZSgxNGRlZykgc2NhbGUoLjcpfQogICAgdG97b3BhY2l0eToxO3RyYW5zZm9ybTpyb3RhdGUodmFyKC0tdGlsdCwwZGVnKSl9\nfQogIC5wY2FyZC5yZWR7Y29sb3I6I2RjMjYyNn0KICAucGNhcmQgLmNvcm5lcntwb3NpdGlvbjphYnNvbHV0ZTt0b3A6NXB4O2xl\nZnQ6N3B4O2ZvbnQtc2l6ZToxNnB4O2ZvbnQtd2VpZ2h0OjkwMDtsaW5lLWhlaWdodDoxO3RleHQtYWxpZ246Y2VudGVyfQogIC5w\nY2FyZCAuY29ybmVyLmJye3RvcDphdXRvO2xlZnQ6YXV0bztib3R0b206NXB4O3JpZ2h0OjdweDt0cmFuc2Zvcm06cm90YXRlKDE4\nMGRlZyl9CiAgLnBjYXJkIC5waXB7cG9zaXRpb246YWJzb2x1dGU7aW5zZXQ6MDtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2Vu\ndGVyO2p1c3RpZnktY29udGVudDpjZW50ZXI7Zm9udC1zaXplOjQycHg7CiAgICB0ZXh0LXNoYWRvdzowIDNweCA1cHggcmdiYSgw\nLDAsMCwuMTgpfQogIC5wY2FyZC5iYWNre2JhY2tncm91bmQ6CiAgICAgIHJlcGVhdGluZy1saW5lYXItZ3JhZGllbnQoNDVkZWcs\ncmdiYSgyNTUsMjU1LDI1NSwuMTYpIDAgNnB4LHRyYW5zcGFyZW50IDZweCAxMnB4KSwKICAgICAgcmFkaWFsLWdyYWRpZW50KGNp\ncmNsZSBhdCA1MCUgNDIlLCM3YzNhZWQsIzMxMmU4MSA3NSUpO2NvbG9yOiNmZmY7CiAgICBib3gtc2hhZG93OjAgMTZweCAyNHB4\nIHJnYmEoMCwwLDAsLjUpLGluc2V0IDAgMCAwIDRweCAjZmZmLGluc2V0IDAgMCAwIDZweCAjMzEyZTgxfQogIC5wY2FyZC5iYWNr\nIC5waXB7Zm9udC1zaXplOjMwcHg7Y29sb3I6dmFyKC0tZ29sZDIpfQogIC5jaGlwc3RhY2t7ZGlzcGxheTpmbGV4O2p1c3RpZnkt\nY29udGVudDpjZW50ZXI7YWxpZ24taXRlbXM6ZmxleC1lbmQ7Z2FwOjE0cHg7bWFyZ2luOjRweCAwIDJweDttaW4taGVpZ2h0OjQ0\ncHh9CiAgLnN0YWNre3Bvc2l0aW9uOnJlbGF0aXZlO3dpZHRoOjQ2cHh9CiAgLnN0YWNrIGl7cG9zaXRpb246YWJzb2x1dGU7bGVm\ndDowO3dpZHRoOjQ2cHg7aGVpZ2h0OjQ2cHg7Ym9yZGVyLXJhZGl1czo1MCU7Ym9yZGVyOjRweCBkYXNoZWQgcmdiYSgyNTUsMjU1\nLDI1NSwuODUpOwogICAgYm94LXNoYWRvdzowIDRweCA4cHggcmdiYSgwLDAsMCwuNDUpLGluc2V0IDAgMCAwIDNweCByZ2JhKDAs\nMCwwLC4yNSl9CiAgLnN0YWNrIGJ7cG9zaXRpb246YWJzb2x1dGU7bGVmdDowO3dpZHRoOjQ2cHg7dGV4dC1hbGlnbjpjZW50ZXI7\nY29sb3I6I2ZmZjtmb250LXNpemU6MTJweDt6LWluZGV4OjI7CiAgICB0ZXh0LXNoYWRvdzowIDFweCAzcHggIzAwMH0KCiAgLyog\nLS0tLS0tLS0tLSBST1VMRVRURTogcmVhbCBzcGlubmluZyB3aGVlbCAtLS0tLS0tLS0tICovCiAgLndoZWVsd3JhcHtwb3NpdGlv\nbjpyZWxhdGl2ZTt3aWR0aDptaW4oMzQwcHgsODZ2dyk7YXNwZWN0LXJhdGlvOjE7bWFyZ2luOjhweCBhdXRvIDRweDsKICAgIGZp\nbHRlcjpkcm9wLXNoYWRvdygwIDMwcHggMzRweCByZ2JhKDAsMCwwLC42NSkpfQogIC53aGVlbHdyYXA6OmJlZm9yZXtjb250ZW50\nOiIiO3Bvc2l0aW9uOmFic29sdXRlO2luc2V0Oi0xM3B4O2JvcmRlci1yYWRpdXM6NTAlO3otaW5kZXg6LTE7CiAgICBiYWNrZ3Jv\ndW5kOmNvbmljLWdyYWRpZW50KGZyb20gdmFyKC0tYSwwZGVnKSwjZmZkMzRkLCM3YzJkMTIsI2ZmZDM0ZCwjN2MyZDEyLCNmZmQz\nNGQpOwogICAgYW5pbWF0aW9uOnNwaW5HbG93IDlzIGxpbmVhciBpbmZpbml0ZTtvcGFjaXR5Oi44NX0KICAjd2hlZWxTdmd7d2lk\ndGg6MTAwJTtoZWlnaHQ6MTAwJTtkaXNwbGF5OmJsb2NrO2JvcmRlci1yYWRpdXM6NTAlOwogICAgYm94LXNoYWRvdzppbnNldCAw\nIDAgMCA2cHggcmdiYSgyNTUsMjExLDc3LC44KSwwIDAgNDRweCByZ2JhKDI1NSwxODAsMCwuMyl9CiAgI3doZWVsUm90b3J7dHJh\nbnNmb3JtLW9yaWdpbjo1MCUgNTAlO3dpbGwtY2hhbmdlOnRyYW5zZm9ybX0KICAucG9pbnRlcntwb3NpdGlvbjphYnNvbHV0ZTt0\nb3A6LTRweDtsZWZ0OjUwJTt0cmFuc2Zvcm06dHJhbnNsYXRlWCgtNTAlKTt6LWluZGV4OjQ7CiAgICB3aWR0aDowO2hlaWdodDow\nO2JvcmRlci1sZWZ0OjEzcHggc29saWQgdHJhbnNwYXJlbnQ7Ym9yZGVyLXJpZ2h0OjEzcHggc29saWQgdHJhbnNwYXJlbnQ7CiAg\nICBib3JkZXItdG9wOjI0cHggc29saWQgdmFyKC0tZ29sZCk7ZmlsdGVyOmRyb3Atc2hhZG93KDAgNHB4IDZweCByZ2JhKDAsMCww\nLC42KSl9CiAgLmJhbGx0cmFja3twb3NpdGlvbjphYnNvbHV0ZTtpbnNldDo0LjUlO2JvcmRlci1yYWRpdXM6NTAlO3BvaW50ZXIt\nZXZlbnRzOm5vbmU7ei1pbmRleDozfQogIC5iYWxse3Bvc2l0aW9uOmFic29sdXRlO3RvcDotN3B4O2xlZnQ6NTAlO3dpZHRoOjE1\ncHg7aGVpZ2h0OjE1cHg7bWFyZ2luLWxlZnQ6LTcuNXB4O2JvcmRlci1yYWRpdXM6NTAlOwogICAgYmFja2dyb3VuZDpyYWRpYWwt\nZ3JhZGllbnQoY2lyY2xlIGF0IDMyJSAyOCUsI2ZmZiwjY2JkNWUxIDU1JSwjNjQ3NDhiKTsKICAgIGJveC1zaGFkb3c6MCA0cHgg\nOHB4IHJnYmEoMCwwLDAsLjY1KSwwIDAgMTJweCByZ2JhKDI1NSwyNTUsMjU1LC41NSl9CiAgLmJldGJvYXJke21heC13aWR0aDo2\nMjBweDttYXJnaW46MTZweCBhdXRvIDRweDtwYWRkaW5nOjE0cHg7Ym9yZGVyLXJhZGl1czoxOHB4OwogICAgYmFja2dyb3VuZDps\naW5lYXItZ3JhZGllbnQoMTY1ZGVnLHJnYmEoNCwxMjAsODcsLjU1KSxyZ2JhKDIsNDQsMzQsLjc1KSk7CiAgICBib3JkZXI6MXB4\nIHNvbGlkIHJnYmEoNTIsMjExLDE1MywuNSk7Ym94LXNoYWRvdzppbnNldCAwIDAgMzRweCByZ2JhKDAsMCwwLC41KSwwIDE4cHgg\nMzRweCByZ2JhKDAsMCwwLC40NSk7CiAgICB0cmFuc2Zvcm06cGVyc3BlY3RpdmUoOTAwcHgpIHJvdGF0ZVgoN2RlZyl9CiAgLm51\nbWdyaWR7ZGlzcGxheTpncmlkO2dyaWQtdGVtcGxhdGUtY29sdW1uczpyZXBlYXQoMTMsMWZyKTtnYXA6NHB4fQogIC5udW17bWFy\nZ2luOjA7cGFkZGluZzo5cHggMDtmb250LXNpemU6MTNweDtmb250LXdlaWdodDo4MDA7Y29sb3I6I2ZmZjtib3JkZXItcmFkaXVz\nOjdweDsKICAgIGJvcmRlcjoxcHggc29saWQgcmdiYSgyNTUsMjU1LDI1NSwuMzUpO2JveC1zaGFkb3c6MCAzcHggMCByZ2JhKDAs\nMCwwLC41NSl9CiAgLm51bS5yZWR7YmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoMTgwZGVnLCNmNDNmNWUsIzlmMTIzOSl9CiAg\nLm51bS5ibGFja3tiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCgxODBkZWcsIzMzNDE1NSwjMDIwNjE3KX0KICAubnVtLmdyZWVu\ne2JhY2tncm91bmQ6bGluZWFyLWdyYWRpZW50KDE4MGRlZywjMjJjNTVlLCMxNjY1MzQpO2dyaWQtcm93OnNwYW4gMX0KICAubnVt\nLnNlbCwub3V0c2lkZSBidXR0b24uc2Vse291dGxpbmU6M3B4IHNvbGlkIHZhcigtLWdvbGQpO291dGxpbmUtb2Zmc2V0OjFweDsK\nICAgIGJveC1zaGFkb3c6MCAwIDE4cHggcmdiYSgyNTUsMjExLDc3LC45NSk7dHJhbnNmb3JtOnRyYW5zbGF0ZVkoLTJweCl9CiAg\nLm51bS5oaXR7YW5pbWF0aW9uOmhpdEdsb3cgLjVzIGVhc2UtaW4tb3V0IDR9CiAgQGtleWZyYW1lcyBoaXRHbG93ezUwJXtib3gt\nc2hhZG93OjAgMCAyNnB4IDZweCByZ2JhKDI1NSwyMTEsNzcsMSl9fQogIC5vdXRzaWRle2Rpc3BsYXk6ZmxleDtnYXA6NnB4O2Zs\nZXgtd3JhcDp3cmFwO21hcmdpbi10b3A6OHB4fQogIC5vdXRzaWRlIGJ1dHRvbntmbGV4OjE7bWluLXdpZHRoOjc2cHg7bWFyZ2lu\nOjA7cGFkZGluZzoxMHB4IDRweDtmb250LXNpemU6MTNweDtjb2xvcjojZWNmZGY1OwogICAgYmFja2dyb3VuZDpyZ2JhKDIsNiwy\nMywuNTUpO2JvcmRlcjoxcHggc29saWQgcmdiYSg1MiwyMTEsMTUzLC42NSk7Ym94LXNoYWRvdzpub25lfQogIEBtZWRpYShtYXgt\nd2lkdGg6NTYwcHgpewogICAgLnJlZWx7d2lkdGg6ODJweDtoZWlnaHQ6MTA4cHh9LnJlZWwtc3RyaXAgc3BhbntoZWlnaHQ6MTA4\ncHg7Zm9udC1zaXplOjUwcHh9CiAgICAucGNhcmR7d2lkdGg6NjJweDtoZWlnaHQ6OTBweH0uY2FyZHN7bWluLWhlaWdodDo5MnB4\nfQogICAgLmJqdGFibGV7Ym9yZGVyLXJhZGl1czozNHB4O3BhZGRpbmc6MjZweCAxMHB4IDIwcHg7Ym9yZGVyLXdpZHRoOjlweH0K\nICAgIC5udW17Zm9udC1zaXplOjExcHg7cGFkZGluZzo4cHggMH0KICAgIC5wYW5lbHtwYWRkaW5nOjE2cHggMTNweH0KICB9CiAg\nQG1lZGlhKHByZWZlcnMtcmVkdWNlZC1tb3Rpb246cmVkdWNlKXsKICAgICosKjo6YmVmb3JlLCo6OmFmdGVye2FuaW1hdGlvbi1k\ndXJhdGlvbjouMDAxcyFpbXBvcnRhbnQ7YW5pbWF0aW9uLWl0ZXJhdGlvbi1jb3VudDoxIWltcG9ydGFudDt0cmFuc2l0aW9uLWR1\ncmF0aW9uOi4wMDFzIWltcG9ydGFudH0KICAgIC5iZzo6YWZ0ZXJ7YW5pbWF0aW9uOm5vbmV9CiAgfQo8L3N0eWxlPgo8L2hlYWQ+\nCjxib2R5Pgo8ZGl2IGNsYXNzPSJiZyI+PC9kaXY+CjxjYW52YXMgaWQ9InBhcnRpY2xlcyI+PC9jYW52YXM+CjxoZWFkZXI+CiAg\nPGgxIGNsYXNzPSJsb2dvIj7wn46wIFRoZSBEaXhpZSBQYWxhY2U8L2gxPgogIDxkaXYgY2xhc3M9InRhZ2xpbmUiPlNsb3RzIMK3\nIEJsYWNramFjayDCtyBSb3VsZXR0ZTwvZGl2PgogIDxkaXYgY2xhc3M9ImRpc2NsYWltZXIiPjxzdHJvbmc+RW50ZXJ0YWlubWVu\ndCBvbmx5Ljwvc3Ryb25nPiBZb3UgcGxheSB3aXRoIGZyZWUgcGxheS1tb25leSBjcmVkaXRzIHRoYXQgaGF2ZSA8c3Ryb25nPm5v\nIGNhc2ggdmFsdWU8L3N0cm9uZz4uIFRoZXJlIGFyZSBubyByZWFsLW1vbmV5IGRlcG9zaXRzLCBwdXJjaGFzZXMsIG9yIHBheW91\ndHMg4oCUIGNyZWRpdHMgY2FuIG5ldmVyIGJlIGJvdWdodCwgc29sZCwgb3IgY2FzaGVkIG91dC4gTmV3IHBsYXllcnMgc3RhcnQg\nd2l0aCA8c3Ryb25nPiQxMC4wMDwvc3Ryb25nPiBpbiBwbGF5IG1vbmV5LjwvZGl2Pgo8L2hlYWRlcj4KPG1haW4+CiAgPCEtLSBB\ndXRoIC0tPgogIDxzZWN0aW9uIGlkPSJhdXRoUGFuZWwiIGNsYXNzPSJwYW5lbCI+CiAgICA8aDIgaWQ9ImF1dGhUaXRsZSI+TG9n\nIGluPC9oMj4KICAgIDxsYWJlbD5Vc2VybmFtZTwvbGFiZWw+PGlucHV0IGlkPSJhdXRoVXNlciIgYXV0b2NvbXBsZXRlPSJ1c2Vy\nbmFtZSI+CiAgICA8bGFiZWw+UGFzc3dvcmQ8L2xhYmVsPjxpbnB1dCBpZD0iYXV0aFBhc3MiIHR5cGU9InBhc3N3b3JkIiBhdXRv\nY29tcGxldGU9ImN1cnJlbnQtcGFzc3dvcmQiPgogICAgPGJ1dHRvbiBpZD0iYXV0aEJ0biI+TG9nIGluPC9idXR0b24+CiAgICA8\nYnV0dG9uIGlkPSJhdXRoVG9nZ2xlIiBjbGFzcz0iZ2hvc3QiPk5ldyBoZXJlPyBDcmVhdGUgYSBmcmVlIGFjY291bnQ8L2J1dHRv\nbj4KICAgIDxkaXYgaWQ9ImF1dGhFcnJvciIgY2xhc3M9ImVycm9yIj48L2Rpdj4KICAgIDxwIGNsYXNzPSJzbWFsbCI+RnJlZSBh\nY2NvdW50LCAkMTAuMDAgaW4gcGxheS1tb25leSBjcmVkaXRzIHRvIHN0YXJ0LiBObyBwYXltZW50IGluZm8sIGV2ZXIuPC9wPgog\nIDwvc2VjdGlvbj4KCiAgPCEtLSBBcHAgLS0+CiAgPHNlY3Rpb24gaWQ9ImFwcFBhbmVsIiBjbGFzcz0iaGlkZGVuIj4KICAgIDxk\naXYgY2xhc3M9InBhbmVsIGJhbGFuY2ViYXIiPgogICAgICA8ZGl2Pkhvd2R5LCA8c3Ryb25nIGlkPSJ3aG9hbWkiPjwvc3Ryb25n\nPjwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJiYWxhbmNlIj48c3BhbiBpZD0iYmFsYW5jZSI+JDAuMDA8L3NwYW4+PHNtYWxsPnBs\nYXktbW9uZXkgY3JlZGl0cyDCtyBubyBjYXNoIHZhbHVlPC9zbWFsbD48L2Rpdj4KICAgICAgPGJ1dHRvbiBpZD0ibG9nb3V0QnRu\nIiBjbGFzcz0iZ2hvc3QiPkxvZyBvdXQ8L2J1dHRvbj4KICAgIDwvZGl2PgoKICAgIDxuYXYgY2xhc3M9InRhYnMiPgogICAgICA8\nYnV0dG9uIGRhdGEtdGFiPSJzbG90cyIgY2xhc3M9ImFjdGl2ZSI+8J+OsCBTbG90czwvYnV0dG9uPgogICAgICA8YnV0dG9uIGRh\ndGEtdGFiPSJibGFja2phY2siPvCfg48gQmxhY2tqYWNrPC9idXR0b24+CiAgICAgIDxidXR0b24gZGF0YS10YWI9InJvdWxldHRl\nIj7wn46hIFJvdWxldHRlPC9idXR0b24+CiAgICAgIDxidXR0b24gZGF0YS10YWI9ImxlYWRlcmJvYXJkIj7wn4+GIExlYWRlcmJv\nYXJkPC9idXR0b24+CiAgICAgIDxidXR0b24gZGF0YS10YWI9ImFkbWluIiBpZD0iYWRtaW5UYWIiIGNsYXNzPSJoaWRkZW4iPvCf\nm6AgQWRtaW48L2J1dHRvbj4KICAgIDwvbmF2PgoKICAgIDxkaXYgaWQ9InRhYi1zbG90cyIgY2xhc3M9InBhbmVsIj4KICAgICAg\nPGRpdiBjbGFzcz0ic3RhZ2UiPjxkaXYgY2xhc3M9ImNhYmluZXQiIGlkPSJjYWJpbmV0Ij4KICAgICAgICA8ZGl2IGNsYXNzPSJt\nYXJxdWVlIiBpZD0ibWFycXVlZSI+PC9kaXY+CiAgICAgICAgPGRpdiBjbGFzcz0icmVlbGJhbmsiIGlkPSJyZWVsYmFuayI+CiAg\nICAgICAgICA8ZGl2IGNsYXNzPSJyZWVsIiBpZD0icmVlbDAiPjxkaXYgY2xhc3M9InJlZWwtc3RyaXAiPjxzcGFuPvCfjrA8L3Nw\nYW4+PC9kaXY+PGRpdiBjbGFzcz0iZ2xhc3MiPjwvZGl2PjwvZGl2PgogICAgICAgICAgPGRpdiBjbGFzcz0icmVlbCIgaWQ9InJl\nZWwxIj48ZGl2IGNsYXNzPSJyZWVsLXN0cmlwIj48c3Bhbj7wn5KOPC9zcGFuPjwvZGl2PjxkaXYgY2xhc3M9ImdsYXNzIj48L2Rp\ndj48L2Rpdj4KICAgICAgICAgIDxkaXYgY2xhc3M9InJlZWwiIGlkPSJyZWVsMiI+PGRpdiBjbGFzcz0icmVlbC1zdHJpcCI+PHNw\nYW4+N++4j+KDozwvc3Bhbj48L2Rpdj48ZGl2IGNsYXNzPSJnbGFzcyI+PC9kaXY+PC9kaXY+CiAgICAgICAgPC9kaXY+CiAgICAg\nICAgPGRpdiBjbGFzcz0icmVzdWx0IiBpZD0ic2xvdFJlc3VsdCI+UGxhY2UgeW91ciBiZXQgYW5kIHNwaW4hPC9kaXY+CiAgICAg\nICAgPGRpdiBjbGFzcz0icm93IiBzdHlsZT0ibWF4LXdpZHRoOjQ0MHB4O21hcmdpbjowIGF1dG8iPgogICAgICAgICAgPGRpdj48\nbGFiZWw+QmV0ICgkIHBsYXkgbW9uZXkpPC9sYWJlbD48aW5wdXQgaWQ9InNsb3RCZXQiIHR5cGU9Im51bWJlciIgbWluPSIwLjAx\nIiBzdGVwPSIwLjI1IiB2YWx1ZT0iMS4wMCI+PC9kaXY+CiAgICAgICAgPC9kaXY+CiAgICAgICAgPGRpdiBjbGFzcz0icXVpY2ti\nZXRzIiBkYXRhLXRhcmdldD0ic2xvdEJldCI+PC9kaXY+CiAgICAgICAgPGJ1dHRvbiBpZD0ic3BpbkJ0biIgY2xhc3M9InNwaW5i\ndG4iPuKWtiBTUElOPC9idXR0b24+CiAgICAgICAgPGRpdiBjbGFzcz0icGF5dGFibGUiPlRocmVlIG9mIGEga2luZCBwYXlzOiDw\nn42SIDXDlyDCtyDwn42LIDjDlyDCtyDwn5SUIDE1w5cgwrcg4q2QIDI1w5cgwrcg8J+SjiA1MMOXIMK3IDfvuI/ig6MgMTAww5c8\nYnI+QW55IHBhaXIgcGF5cyAyw5cuPC9kaXY+CiAgICAgIDwvZGl2PjwvZGl2PgogICAgPC9kaXY+CgogICAgPGRpdiBpZD0idGFi\nLWJsYWNramFjayIgY2xhc3M9InBhbmVsIGhpZGRlbiI+CiAgICAgIDxkaXYgY2xhc3M9ImJqdGFibGUiPgogICAgICAgIDxkaXYg\nY2xhc3M9ImhhbmRsYWJlbCI+RGVhbGVyIDxzcGFuIGNsYXNzPSJ2YWwiIGlkPSJkZWFsZXJWYWx1ZSI+4oCTPC9zcGFuPjwvZGl2\nPgogICAgICAgIDxkaXYgY2xhc3M9ImNhcmRzIiBpZD0iZGVhbGVyQ2FyZHMiPjwvZGl2PgogICAgICAgIDxkaXYgY2xhc3M9ImNo\naXBzdGFjayIgaWQ9ImNoaXBTdGFjayI+PC9kaXY+CiAgICAgICAgPGRpdiBjbGFzcz0iaGFuZGxhYmVsIj5Zb3VyIGhhbmQgPHNw\nYW4gY2xhc3M9InZhbCIgaWQ9InBsYXllclZhbHVlIj7igJM8L3NwYW4+PC9kaXY+CiAgICAgICAgPGRpdiBjbGFzcz0iY2FyZHMi\nIGlkPSJwbGF5ZXJDYXJkcyI+PC9kaXY+CiAgICAgIDwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJyZXN1bHQiIGlkPSJialJlc3Vs\ndCI+UGxhY2UgeW91ciBiZXQgYW5kIGRlYWwhPC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InJvdyIgc3R5bGU9Im1heC13aWR0aDo2\nMjBweDttYXJnaW46MCBhdXRvIj4KICAgICAgICA8ZGl2PjxsYWJlbD5CZXQgKCQgcGxheSBtb25leSk8L2xhYmVsPjxpbnB1dCBp\nZD0iYmpCZXQiIHR5cGU9Im51bWJlciIgbWluPSIwLjAxIiBzdGVwPSIwLjI1IiB2YWx1ZT0iMS4wMCI+PC9kaXY+CiAgICAgICAg\nPGJ1dHRvbiBpZD0iZGVhbEJ0biI+REVBTDwvYnV0dG9uPgogICAgICAgIDxidXR0b24gaWQ9ImhpdEJ0biIgY2xhc3M9ImhpZGRl\nbiI+SElUPC9idXR0b24+CiAgICAgICAgPGJ1dHRvbiBpZD0ic3RhbmRCdG4iIGNsYXNzPSJoaWRkZW4iPlNUQU5EPC9idXR0b24+\nCiAgICAgICAgPGJ1dHRvbiBpZD0iZG91YmxlQnRuIiBjbGFzcz0iaGlkZGVuIj5ET1VCTEU8L2J1dHRvbj4KICAgICAgPC9kaXY+\nCiAgICAgIDxkaXYgY2xhc3M9InF1aWNrYmV0cyIgZGF0YS10YXJnZXQ9ImJqQmV0Ij48L2Rpdj4KICAgICAgPHAgY2xhc3M9InNt\nYWxsIiBzdHlsZT0idGV4dC1hbGlnbjpjZW50ZXIiPkJsYWNramFjayBwYXlzIDMgdG8gMi4gRGVhbGVyIHN0YW5kcyBvbiAxNy48\nL3A+CiAgICA8L2Rpdj4KCiAgICA8ZGl2IGlkPSJ0YWItcm91bGV0dGUiIGNsYXNzPSJwYW5lbCBoaWRkZW4iPgogICAgICA8ZGl2\nIGNsYXNzPSJ3aGVlbHdyYXAiPgogICAgICAgIDxkaXYgY2xhc3M9InBvaW50ZXIiPjwvZGl2PgogICAgICAgIDxzdmcgaWQ9Indo\nZWVsU3ZnIiB2aWV3Qm94PSIwIDAgNDAwIDQwMCIgYXJpYS1sYWJlbD0iUm91bGV0dGUgd2hlZWwiPgogICAgICAgICAgPGcgaWQ9\nIndoZWVsUm90b3IiPjwvZz4KICAgICAgICAgIDxjaXJjbGUgY3g9IjIwMCIgY3k9IjIwMCIgcj0iODYiIGZpbGw9InVybCgjaHVi\nR3JhZCkiIHN0cm9rZT0iI2ZmZDM0ZCIgc3Ryb2tlLXdpZHRoPSIzIi8+CiAgICAgICAgICA8ZGVmcz48cmFkaWFsR3JhZGllbnQg\naWQ9Imh1YkdyYWQiIGN4PSIzOCUiIGN5PSIzMiUiPgogICAgICAgICAgICA8c3RvcCBvZmZzZXQ9IjAlIiBzdG9wLWNvbG9yPSIj\nZmRlNjhhIi8+PHN0b3Agb2Zmc2V0PSI1NSUiIHN0b3AtY29sb3I9IiNiNDUzMDkiLz48c3RvcCBvZmZzZXQ9IjEwMCUiIHN0b3At\nY29sb3I9IiM0NTFhMDMiLz4KICAgICAgICAgIDwvcmFkaWFsR3JhZGllbnQ+PC9kZWZzPgogICAgICAgICAgPHRleHQgaWQ9Indo\nZWVsQ2VudGVyIiB4PSIyMDAiIHk9IjIxNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSI0NiIgZm9udC13ZWlnaHQ9\nIjkwMCIgZmlsbD0iI2ZmZjdjYyI+PzwvdGV4dD4KICAgICAgICA8L3N2Zz4KICAgICAgICA8ZGl2IGNsYXNzPSJiYWxsdHJhY2si\nIGlkPSJiYWxsVHJhY2siPjxkaXYgY2xhc3M9ImJhbGwiPjwvZGl2PjwvZGl2PgogICAgICA8L2Rpdj4KICAgICAgPGRpdiBjbGFz\ncz0icmVzdWx0IiBpZD0icm91bGV0dGVSZXN1bHQiPlBpY2sgeW91ciBiZXQgYW5kIHNwaW4gdGhlIHdoZWVsITwvZGl2PgogICAg\nICA8ZGl2IGNsYXNzPSJiZXRib2FyZCI+CiAgICAgICAgPGRpdiBjbGFzcz0ibnVtZ3JpZCIgaWQ9Im51bUdyaWQiPjwvZGl2Pgog\nICAgICAgIDxkaXYgY2xhc3M9Im91dHNpZGUiIGlkPSJvdXRzaWRlQmV0cyI+PC9kaXY+CiAgICAgIDwvZGl2PgogICAgICA8ZGl2\nIGNsYXNzPSJyb3ciIHN0eWxlPSJtYXgtd2lkdGg6NjgwcHg7bWFyZ2luOjE0cHggYXV0byAwIj4KICAgICAgICA8ZGl2PjxsYWJl\nbD5CZXQgKCQgcGxheSBtb25leSk8L2xhYmVsPjxpbnB1dCBpZD0icm91bGV0dGVCZXQiIHR5cGU9Im51bWJlciIgbWluPSIwLjAx\nIiBzdGVwPSIwLjI1IiB2YWx1ZT0iMS4wMCI+PC9kaXY+CiAgICAgICAgPGRpdj48bGFiZWw+QmV0IG9uPC9sYWJlbD4KICAgICAg\nICAgIDxzZWxlY3QgaWQ9InJvdWxldHRlQ2hvaWNlIj4KICAgICAgICAgICAgPG9wdGlvbiB2YWx1ZT0icmVkIj5SZWQgKDEgdG8g\nMSk8L29wdGlvbj48b3B0aW9uIHZhbHVlPSJibGFjayI+QmxhY2sgKDEgdG8gMSk8L29wdGlvbj4KICAgICAgICAgICAgPG9wdGlv\nbiB2YWx1ZT0iZXZlbiI+RXZlbiAoMSB0byAxKTwvb3B0aW9uPjxvcHRpb24gdmFsdWU9Im9kZCI+T2RkICgxIHRvIDEpPC9vcHRp\nb24+CiAgICAgICAgICAgIDxvcHRpb24gdmFsdWU9ImxvdyI+MeKAkzE4ICgxIHRvIDEpPC9vcHRpb24+PG9wdGlvbiB2YWx1ZT0i\naGlnaCI+MTnigJMzNiAoMSB0byAxKTwvb3B0aW9uPgogICAgICAgICAgICA8b3B0aW9uIHZhbHVlPSJkb3plbjoxIj4xc3QgZG96\nZW4gMeKAkzEyICgyIHRvIDEpPC9vcHRpb24+PG9wdGlvbiB2YWx1ZT0iZG96ZW46MiI+Mm5kIGRvemVuIDEz4oCTMjQgKDIgdG8g\nMSk8L29wdGlvbj48b3B0aW9uIHZhbHVlPSJkb3plbjozIj4zcmQgZG96ZW4gMjXigJMzNiAoMiB0byAxKTwvb3B0aW9uPgogICAg\nICAgICAgICA8b3B0aW9uIHZhbHVlPSJudW1iZXIiPlNpbmdsZSBudW1iZXIgKDM1IHRvIDEpPC9vcHRpb24+CiAgICAgICAgICA8\nL3NlbGVjdD48L2Rpdj4KICAgICAgICA8ZGl2IGlkPSJyb3VsZXR0ZU51bWJlcldyYXAiIGNsYXNzPSJoaWRkZW4iPjxsYWJlbD5O\ndW1iZXIgMOKAkzM2PC9sYWJlbD48aW5wdXQgaWQ9InJvdWxldHRlTnVtYmVyIiB0eXBlPSJudW1iZXIiIG1pbj0iMCIgbWF4PSIz\nNiIgdmFsdWU9IjciPjwvZGl2PgogICAgICAgIDxidXR0b24gaWQ9InJvdWxldHRlQnRuIj5TUElOPC9idXR0b24+CiAgICAgIDwv\nZGl2PgogICAgICA8ZGl2IGNsYXNzPSJxdWlja2JldHMiIGRhdGEtdGFyZ2V0PSJyb3VsZXR0ZUJldCI+PC9kaXY+CiAgICAgIDxw\nIGNsYXNzPSJzbWFsbCIgc3R5bGU9InRleHQtYWxpZ246Y2VudGVyIj5FdXJvcGVhbiB3aGVlbCwgc2luZ2xlIHplcm8uIFRhcCBh\nIG51bWJlciBvciBvdXRzaWRlIGJldCBvbiB0aGUgYm9hcmQsIG9yIHVzZSB0aGUgbWVudS48L3A+CiAgICA8L2Rpdj4KCiAgICA8\nZGl2IGlkPSJ0YWItbGVhZGVyYm9hcmQiIGNsYXNzPSJwYW5lbCBoaWRkZW4iPgogICAgICA8aDI+8J+PhiBMZWFkZXJib2FyZDwv\naDI+CiAgICAgIDxwIGNsYXNzPSJzbWFsbCI+UmFua2VkIGJ5IGN1cnJlbnQgcGxheS1tb25leSBiYWxhbmNlLiBFbnRlcnRhaW5t\nZW50IGNyZWRpdHMgb25seSDigJQgbm8gY2FzaCB2YWx1ZSwgbm90aGluZyB0byB3aW4gb3IgY2FzaCBvdXQuPC9wPgogICAgICA8\nZGl2IHN0eWxlPSJvdmVyZmxvdy14OmF1dG8iPjx0YWJsZT4KICAgICAgICA8dGhlYWQ+PHRyPjx0aD4jPC90aD48dGg+UGxheWVy\nPC90aD48dGg+QmFsYW5jZTwvdGg+PHRoPkJpZ2dlc3Qgd2luPC90aD48L3RyPjwvdGhlYWQ+CiAgICAgICAgPHRib2R5IGlkPSJs\nZWFkZXJib2FyZEJvZHkiPjwvdGJvZHk+CiAgICAgIDwvdGFibGU+PC9kaXY+CiAgICA8L2Rpdj4KCiAgICA8ZGl2IGlkPSJ0YWIt\nYWRtaW4iIGNsYXNzPSJwYW5lbCBoaWRkZW4iPgogICAgICA8aDI+8J+boCBBZG1pbiDigJQgcGxheWVyIGNyZWRpdHM8L2gyPgog\nICAgICA8cCBjbGFzcz0ic21hbGwiPkFkZCBvciB0YWtlIGF3YXkgcGxheS1tb25leSBjcmVkaXRzLCBzZXQgYW4gZXhhY3QgYmFs\nYW5jZSwgb3IgZGlzYWJsZSBhIHBsYXllci4gQW1vdW50cyBhcmUgaW4gcGxheS1tb25leSBkb2xsYXJzIChubyBjYXNoIHZhbHVl\nKS48L3A+CiAgICAgIDxkaXYgY2xhc3M9InJvdyIgc3R5bGU9Im1heC13aWR0aDo1MjBweCI+CiAgICAgICAgPGRpdj48bGFiZWw+\nTmV3LXBsYXllciBzdGFydGluZyBiYWxhbmNlICgkKTwvbGFiZWw+PGlucHV0IGlkPSJzdGFydGluZ0Ftb3VudCIgdHlwZT0ibnVt\nYmVyIiBtaW49IjAiIHN0ZXA9IjAuMjUiPjwvZGl2PgogICAgICAgIDxidXR0b24gaWQ9InNhdmVTdGFydGluZ0J0biI+U2F2ZSBz\ndGFydGluZyBhbW91bnQ8L2J1dHRvbj4KICAgICAgPC9kaXY+CiAgICAgIDxkaXYgaWQ9ImFkbWluTXNnIiBjbGFzcz0icmVzdWx0\nIiBzdHlsZT0iZm9udC1zaXplOjE2cHg7dGV4dC1hbGlnbjpsZWZ0Ij48L2Rpdj4KICAgICAgPGRpdiBzdHlsZT0ib3ZlcmZsb3ct\neDphdXRvIj48dGFibGU+CiAgICAgICAgPHRoZWFkPjx0cj48dGg+UGxheWVyPC90aD48dGg+Um9sZTwvdGg+PHRoPkJhbGFuY2U8\nL3RoPjx0aD5TdGF0dXM8L3RoPjx0aD5BZGp1c3QgKCQpPC90aD48dGg+QWN0aW9uczwvdGg+PC90cj48L3RoZWFkPgogICAgICAg\nIDx0Ym9keSBpZD0icGxheWVyc0JvZHkiPjwvdGJvZHk+CiAgICAgIDwvdGFibGU+PC9kaXY+CiAgICA8L2Rpdj4KICA8L3NlY3Rp\nb24+CjwvbWFpbj4KPGZvb3Rlcj5UaGUgRGl4aWUgUGFsYWNlIMK3IEZvciBlbnRlcnRhaW5tZW50IG9ubHkgwrcgUGxheS1tb25l\neSBjcmVkaXRzIGhhdmUgbm8gY2FzaCB2YWx1ZSBhbmQgY2Fubm90IGJlIGJvdWdodCwgc29sZCwgb3IgcmVkZWVtZWQuPC9mb290\nZXI+Cgo8c2NyaXB0Pgpjb25zdCAkID0gaWQgPT4gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoaWQpOwpjb25zdCBmbXQgPSBjcmVk\naXRzID0+ICckJyArIChjcmVkaXRzLzEwMCkudG9GaXhlZCgyKTsKY29uc3QgdG9DcmVkaXRzID0gZG9sbGFycyA9PiBNYXRoLnJv\ndW5kKHBhcnNlRmxvYXQoZG9sbGFycykgKiAxMDApOwpjb25zdCByZWR1Y2VkID0gbWF0Y2hNZWRpYSgnKHByZWZlcnMtcmVkdWNl\nZC1tb3Rpb246IHJlZHVjZSknKS5tYXRjaGVzOwpsZXQgbWUgPSBudWxsLCBzaWdudXBNb2RlID0gZmFsc2U7CgovKiBGbG9hdGlu\nZyBuZW9uIHBhcnRpY2xlcyAqLwooZnVuY3Rpb24oKXsKICBpZiAocmVkdWNlZCkgcmV0dXJuOwogIGNvbnN0IGMgPSAkKCdwYXJ0\naWNsZXMnKSwgeCA9IGMuZ2V0Q29udGV4dCgnMmQnKTsgbGV0IFcsIEgsIGRvdHMgPSBbXTsKICBmdW5jdGlvbiBzaXplKCl7IFcg\nPSBjLndpZHRoID0gaW5uZXJXaWR0aDsgSCA9IGMuaGVpZ2h0ID0gaW5uZXJIZWlnaHQ7IH0KICBzaXplKCk7IGFkZEV2ZW50TGlz\ndGVuZXIoJ3Jlc2l6ZScsIHNpemUpOwogIGNvbnN0IGNvbG9ycyA9IFsnI2ZmZDM0ZCcsJyMyMmQzZWUnLCcjYTg1NWY3JywnI2Vj\nNDg5OSddOwogIGZvciAobGV0IGkgPSAwOyBpIDwgNTU7IGkrKykgZG90cy5wdXNoKHt4Ok1hdGgucmFuZG9tKCksIHk6TWF0aC5y\nYW5kb20oKSwgcjouOCtNYXRoLnJhbmRvbSgpKjIuMiwKICAgIHM6LjAwMDEyK01hdGgucmFuZG9tKCkqLjAwMDQ1LCBkcmlmdDoo\nTWF0aC5yYW5kb20oKS0uNSkqLjAwMDIsIGNvbDpjb2xvcnNbaSU0XSwgcGg6TWF0aC5yYW5kb20oKSo2LjI4fSk7CiAgKGZ1bmN0\naW9uIHRpY2sodCl7CiAgICB4LmNsZWFyUmVjdCgwLDAsVyxIKTsKICAgIGZvciAoY29uc3QgZCBvZiBkb3RzKXsKICAgICAgZC55\nIC09IGQuczsgZC54ICs9IGQuZHJpZnQgKyBNYXRoLnNpbih0LzE2MDAgKyBkLnBoKSouMDAwMTI7CiAgICAgIGlmIChkLnkgPCAt\nLjAyKXsgZC55ID0gMS4wMjsgZC54ID0gTWF0aC5yYW5kb20oKTsgfQogICAgICB4Lmdsb2JhbEFscGhhID0gLjM1ICsgLjQqTWF0\naC5hYnMoTWF0aC5zaW4odC85MDAgKyBkLnBoKSk7CiAgICAgIHguZmlsbFN0eWxlID0gZC5jb2w7IHguc2hhZG93Q29sb3IgPSBk\nLmNvbDsgeC5zaGFkb3dCbHVyID0gOTsKICAgICAgeC5iZWdpblBhdGgoKTsgeC5hcmMoZC54KlcsIGQueSpILCBkLnIsIDAsIDYu\nMjkpOyB4LmZpbGwoKTsKICAgIH0KICAgIHJlcXVlc3RBbmltYXRpb25GcmFtZSh0aWNrKTsKICB9KSgwKTsKfSkoKTsKCi8qIE1h\ncnF1ZWUgYnVsYnMgKyBxdWljay1iZXQgY2hpcHMgKi8KJCgnbWFycXVlZScpLmlubmVySFRNTCA9ICc8c3BhbiBjbGFzcz0iYnVs\nYiI+PC9zcGFuPicucmVwZWF0KDEyKTsKZG9jdW1lbnQucXVlcnlTZWxlY3RvckFsbCgnLnF1aWNrYmV0cycpLmZvckVhY2goYm94\nID0+IHsKICBib3guaW5uZXJIVE1MID0gWzEsNSwyNSwxMDBdLm1hcCh2ID0+CiAgICBgPGJ1dHRvbiB0eXBlPSJidXR0b24iIGNs\nYXNzPSJjaGlwYnRuIGNoaXAtJHt2fSIgZGF0YS12PSIke3Z9IiB0aXRsZT0iQmV0ICQke3Z9Ij4kJHt2fTwvYnV0dG9uPmApLmpv\naW4oJycpOwogIGJveC5xdWVyeVNlbGVjdG9yQWxsKCdidXR0b24nKS5mb3JFYWNoKGIgPT4gYi5vbmNsaWNrID0gKCkgPT4gewog\nICAgY29uc3QgaW5wdXQgPSAkKGJveC5kYXRhc2V0LnRhcmdldCk7CiAgICBpbnB1dC52YWx1ZSA9ICgocGFyc2VGbG9hdChpbnB1\ndC52YWx1ZSkgfHwgMCkgKyAoK2IuZGF0YXNldC52KSkudG9GaXhlZCgyKTsKICAgIGlucHV0LmRpc3BhdGNoRXZlbnQobmV3IEV2\nZW50KCdpbnB1dCcpKTsKICB9KTsKfSk7Cgphc3luYyBmdW5jdGlvbiBhcGkocGF0aCwgYm9keSkgewogIGNvbnN0IHJlcyA9IGF3\nYWl0IGZldGNoKHBhdGgsIGJvZHkgPT09IHVuZGVmaW5lZCA/IHt9IDogewogICAgbWV0aG9kOiAnUE9TVCcsIGhlYWRlcnM6IHsn\nQ29udGVudC1UeXBlJzonYXBwbGljYXRpb24vanNvbid9LCBib2R5OiBKU09OLnN0cmluZ2lmeShib2R5KQogIH0pOwogIGNvbnN0\nIGRhdGEgPSBhd2FpdCByZXMuanNvbigpLmNhdGNoKCgpID0+ICh7fSkpOwogIGlmICghcmVzLm9rKSB0aHJvdyBuZXcgRXJyb3Io\nZGF0YS5lcnJvciB8fCAnU29tZXRoaW5nIHdlbnQgd3JvbmcuJyk7CiAgcmV0dXJuIGRhdGE7Cn0KbGV0IHNob3duQmFsYW5jZSA9\nIDA7CmZ1bmN0aW9uIHNldEJhbGFuY2UoY3JlZGl0cyl7CiAgaWYgKG1lKSBtZS5jcmVkaXRzID0gY3JlZGl0czsKICBjb25zdCBm\ncm9tID0gc2hvd25CYWxhbmNlLCBzdGFydCA9IHBlcmZvcm1hbmNlLm5vdygpLCBkdXIgPSByZWR1Y2VkID8gMCA6IDY1MDsKICBz\naG93bkJhbGFuY2UgPSBjcmVkaXRzOwogIGlmICghZHVyKXsgJCgnYmFsYW5jZScpLnRleHRDb250ZW50ID0gZm10KGNyZWRpdHMp\nOyByZXR1cm47IH0KICAoZnVuY3Rpb24gc3RlcCh0KXsKICAgIGNvbnN0IHAgPSBNYXRoLm1pbigxLCAodCAtIHN0YXJ0KSAvIGR1\nciksIGUgPSAxIC0gTWF0aC5wb3coMSAtIHAsIDMpOwogICAgJCgnYmFsYW5jZScpLnRleHRDb250ZW50ID0gZm10KE1hdGgucm91\nbmQoZnJvbSArIChjcmVkaXRzIC0gZnJvbSkgKiBlKSk7CiAgICBpZiAocCA8IDEpIHJlcXVlc3RBbmltYXRpb25GcmFtZShzdGVw\nKTsKICB9KShzdGFydCk7Cn0KZnVuY3Rpb24gY2VsZWJyYXRlKGhvc3QpewogIGlmIChyZWR1Y2VkKSByZXR1cm47CiAgY29uc3Qg\nY29sb3JzID0gWycjZmZkMzRkJywnIzIyZDNlZScsJyNlYzQ4OTknLCcjYTg1NWY3JywnIzRhZGU4MCddOwogIGZvciAobGV0IGkg\nPSAwOyBpIDwgNDY7IGkrKyl7CiAgICBjb25zdCBzID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnc3BhbicpOyBzLmNsYXNzTmFt\nZSA9ICdjb25mZXR0aSc7CiAgICBzLnN0eWxlLmJhY2tncm91bmQgPSBjb2xvcnNbaSAlIGNvbG9ycy5sZW5ndGhdOwogICAgcy5z\ndHlsZS5sZWZ0ID0gJzUwJSc7IHMuc3R5bGUudG9wID0gJzM4JSc7IGhvc3QuYXBwZW5kQ2hpbGQocyk7CiAgICBjb25zdCBhbmcg\nPSBNYXRoLnJhbmRvbSgpKk1hdGguUEkqMiwgZGlzdCA9IDkwICsgTWF0aC5yYW5kb20oKSoxOTA7CiAgICBzLmFuaW1hdGUoWwog\nICAgICB7dHJhbnNmb3JtOid0cmFuc2xhdGUoMCwwKSByb3RhdGUoMGRlZyknLCBvcGFjaXR5OjF9LAogICAgICB7dHJhbnNmb3Jt\nOmB0cmFuc2xhdGUoJHtNYXRoLmNvcyhhbmcpKmRpc3R9cHgsJHtNYXRoLnNpbihhbmcpKmRpc3QgKyAxNzB9cHgpIHJvdGF0ZSgk\nezU0MCtNYXRoLnJhbmRvbSgpKjU0MH1kZWcpYCwgb3BhY2l0eTowfQogICAgXSwge2R1cmF0aW9uOjExMDAgKyBNYXRoLnJhbmRv\nbSgpKjcwMCwgZWFzaW5nOidjdWJpYy1iZXppZXIoLjE1LC44LC40LDEpJ30pLm9uZmluaXNoID0gKCkgPT4gcy5yZW1vdmUoKTsK\nICB9Cn0KZnVuY3Rpb24gc2hvd0FwcCh1c2VyKXsKICBtZSA9IHVzZXI7CiAgJCgnYXV0aFBhbmVsJykuY2xhc3NMaXN0LmFkZCgn\naGlkZGVuJyk7ICQoJ2FwcFBhbmVsJykuY2xhc3NMaXN0LnJlbW92ZSgnaGlkZGVuJyk7CiAgJCgnd2hvYW1pJykudGV4dENvbnRl\nbnQgPSB1c2VyLnVzZXJuYW1lICsgKHVzZXIucm9sZT09PSdhZG1pbicgPyAnIChhZG1pbiknIDogJycpOwogIHNob3duQmFsYW5j\nZSA9IHVzZXIuY3JlZGl0czsgJCgnYmFsYW5jZScpLnRleHRDb250ZW50ID0gZm10KHVzZXIuY3JlZGl0cyk7CiAgJCgnYWRtaW5U\nYWInKS5jbGFzc0xpc3QudG9nZ2xlKCdoaWRkZW4nLCB1c2VyLnJvbGUgIT09ICdhZG1pbicpOwogIGlmICh1c2VyLnJvbGUgPT09\nICdhZG1pbicpIGxvYWRBZG1pbigpOwp9CiQoJ2F1dGhUb2dnbGUnKS5vbmNsaWNrID0gKCkgPT4gewogIHNpZ251cE1vZGUgPSAh\nc2lnbnVwTW9kZTsKICAkKCdhdXRoVGl0bGUnKS50ZXh0Q29udGVudCA9IHNpZ251cE1vZGUgPyAnQ3JlYXRlIHlvdXIgZnJlZSBh\nY2NvdW50JyA6ICdMb2cgaW4nOwogICQoJ2F1dGhCdG4nKS50ZXh0Q29udGVudCA9IHNpZ251cE1vZGUgPyAnU2lnbiB1cCAmIGdl\ndCAkMTAuMDAgcGxheSBtb25leScgOiAnTG9nIGluJzsKICAkKCdhdXRoVG9nZ2xlJykudGV4dENvbnRlbnQgPSBzaWdudXBNb2Rl\nID8gJ0FscmVhZHkgaGF2ZSBhbiBhY2NvdW50PyBMb2cgaW4nIDogJ05ldyBoZXJlPyBDcmVhdGUgYSBmcmVlIGFjY291bnQnOwog\nICQoJ2F1dGhFcnJvcicpLnRleHRDb250ZW50ID0gJyc7Cn07CiQoJ2F1dGhCdG4nKS5vbmNsaWNrID0gYXN5bmMgKCkgPT4gewog\nICQoJ2F1dGhFcnJvcicpLnRleHRDb250ZW50ID0gJyc7CiAgdHJ5IHsKICAgIGNvbnN0IGRhdGEgPSBhd2FpdCBhcGkoc2lnbnVw\nTW9kZSA/ICcvYXBpL3NpZ251cCcgOiAnL2FwaS9sb2dpbicsCiAgICAgIHsgdXNlcm5hbWU6ICQoJ2F1dGhVc2VyJykudmFsdWUu\ndHJpbSgpLCBwYXNzd29yZDogJCgnYXV0aFBhc3MnKS52YWx1ZSB9KTsKICAgIHNob3dBcHAoZGF0YS51c2VyKTsKICB9IGNhdGNo\nKGUpeyAkKCdhdXRoRXJyb3InKS50ZXh0Q29udGVudCA9IGUubWVzc2FnZTsgfQp9OwokKCdhdXRoUGFzcycpLmFkZEV2ZW50TGlz\ndGVuZXIoJ2tleWRvd24nLCBlID0+IHsgaWYgKGUua2V5ID09PSAnRW50ZXInKSAkKCdhdXRoQnRuJykuY2xpY2soKTsgfSk7CiQo\nJ2xvZ291dEJ0bicpLm9uY2xpY2sgPSBhc3luYyAoKSA9PiB7IGF3YWl0IGFwaSgnL2FwaS9sb2dvdXQnLCB7fSk7IGxvY2F0aW9u\nLnJlbG9hZCgpOyB9OwoKZG9jdW1lbnQucXVlcnlTZWxlY3RvckFsbCgnbmF2LnRhYnMgYnV0dG9uJykuZm9yRWFjaChidG4gPT4g\nYnRuLm9uY2xpY2sgPSAoKSA9PiB7CiAgZG9jdW1lbnQucXVlcnlTZWxlY3RvckFsbCgnbmF2LnRhYnMgYnV0dG9uJykuZm9yRWFj\naChiID0+IGIuY2xhc3NMaXN0LnRvZ2dsZSgnYWN0aXZlJywgYiA9PT0gYnRuKSk7CiAgWydzbG90cycsJ2JsYWNramFjaycsJ3Jv\ndWxldHRlJywnbGVhZGVyYm9hcmQnLCdhZG1pbiddLmZvckVhY2godCA9PiAkKCd0YWItJyt0KS5jbGFzc0xpc3QudG9nZ2xlKCdo\naWRkZW4nLCB0ICE9PSBidG4uZGF0YXNldC50YWIpKTsKICBpZiAoYnRuLmRhdGFzZXQudGFiID09PSAnYWRtaW4nKSBsb2FkQWRt\naW4oKTsKICBpZiAoYnRuLmRhdGFzZXQudGFiID09PSAnbGVhZGVyYm9hcmQnKSBsb2FkTGVhZGVyYm9hcmQoKTsKfSk7CgovKiAt\nLS0tLS0tLS0tIFNsb3RzIC0tLS0tLS0tLS0gKi8KY29uc3QgU1lNQk9MUyA9IFsn8J+NkicsJ/CfjYsnLCfwn5SUJywn4q2QJywn\n8J+SjicsJzfvuI/ig6MnXTsKZnVuY3Rpb24gcmVlbFN0cmlwKGkpeyByZXR1cm4gJCgncmVlbCcraSkucXVlcnlTZWxlY3Rvcign\nLnJlZWwtc3RyaXAnKTsgfQpmdW5jdGlvbiBzZXRSZWVsKGksIHN5bSl7CiAgY29uc3QgaCA9ICQoJ3JlZWwnK2kpLmNsaWVudEhl\naWdodDsKICByZWVsU3RyaXAoaSkuaW5uZXJIVE1MID0gYDxzcGFuPiR7U1lNQk9MU1tNYXRoLmZsb29yKE1hdGgucmFuZG9tKCkq\nNildfTwvc3Bhbj48c3Bhbj4ke3N5bX08L3NwYW4+PHNwYW4+JHtTWU1CT0xTW01hdGguZmxvb3IoTWF0aC5yYW5kb20oKSo2KV19\nPC9zcGFuPmA7CiAgcmVlbFN0cmlwKGkpLnN0eWxlLnRyYW5zZm9ybSA9IGB0cmFuc2xhdGVZKCR7LWh9cHgpYDsKfQpbMCwxLDJd\nLmZvckVhY2goaSA9PiBzZXRSZWVsKGksIFsn8J+OsCcsJ/Cfko4nLCc377iP4oOjJ11baV0pKTsKJCgnc3BpbkJ0bicpLm9uY2xp\nY2sgPSBhc3luYyAoKSA9PiB7CiAgY29uc3QgYmV0ID0gdG9DcmVkaXRzKCQoJ3Nsb3RCZXQnKS52YWx1ZSk7CiAgaWYgKCFiZXQg\nfHwgYmV0IDwgMSkgcmV0dXJuICQoJ3Nsb3RSZXN1bHQnKS50ZXh0Q29udGVudCA9ICdFbnRlciBhIGJldC4nOwogICQoJ3NwaW5C\ndG4nKS5kaXNhYmxlZCA9IHRydWU7CiAgJCgnY2FiaW5ldCcpLmNsYXNzTGlzdC5yZW1vdmUoJ3dpbicpOwogICQoJ3Nsb3RSZXN1\nbHQnKS5jbGFzc0xpc3QucmVtb3ZlKCd3aW4nKTsKICAkKCdzbG90UmVzdWx0JykudGV4dENvbnRlbnQgPSAnU3Bpbm5pbmfigKYn\nOwogIGNvbnN0IHRpbWVycyA9IFswLDEsMl0ubWFwKGkgPT4gewogICAgJCgncmVlbCcraSkuY2xhc3NMaXN0LmFkZCgnc3Bpbm5p\nbmcnKTsgJCgncmVlbCcraSkuY2xhc3NMaXN0LnJlbW92ZSgnbGFuZCcpOwogICAgcmV0dXJuIHNldEludGVydmFsKCgpID0+IHNl\ndFJlZWwoaSwgU1lNQk9MU1tNYXRoLmZsb29yKE1hdGgucmFuZG9tKCkqNildKSwgNzUpOwogIH0pOwogIHRyeSB7CiAgICBjb25z\ndCByID0gYXdhaXQgYXBpKCcvYXBpL2dhbWVzL3Nsb3RzJywgeyBiZXQgfSk7CiAgICBjb25zdCBzdG9wcyA9IHJlZHVjZWQgPyBb\nNjAsOTAsMTIwXSA6IFs3NTAsIDExNTAsIDE1NTBdOwogICAgc3RvcHMuZm9yRWFjaCgobXMsIGkpID0+IHNldFRpbWVvdXQoKCkg\nPT4gewogICAgICBjbGVhckludGVydmFsKHRpbWVyc1tpXSk7CiAgICAgICQoJ3JlZWwnK2kpLmNsYXNzTGlzdC5yZW1vdmUoJ3Nw\naW5uaW5nJyk7CiAgICAgIHNldFJlZWwoaSwgci5yZWVsc1tpXSk7CiAgICAgICQoJ3JlZWwnK2kpLmNsYXNzTGlzdC5hZGQoJ2xh\nbmQnKTsKICAgICAgaWYgKGkgPT09IDIpewogICAgICAgIGlmIChyLnBheW91dCA+IDApewogICAgICAgICAgJCgnY2FiaW5ldCcp\nLmNsYXNzTGlzdC5hZGQoJ3dpbicpOyBjZWxlYnJhdGUoJCgnY2FiaW5ldCcpKTsKICAgICAgICAgICQoJ3Nsb3RSZXN1bHQnKS5j\nbGFzc0xpc3QuYWRkKCd3aW4nKTsKICAgICAgICAgICQoJ3Nsb3RSZXN1bHQnKS50ZXh0Q29udGVudCA9IGDwn46JIFlvdSB3aW4g\nJHtmbXQoci5wYXlvdXQpfSBwbGF5IG1vbmV5ICgke3IubXVsdGlwbGllcn3DlykhYDsKICAgICAgICB9IGVsc2UgJCgnc2xvdFJl\nc3VsdCcpLnRleHRDb250ZW50ID0gYE5vIHdpbiDigJQgJHtmbXQoYmV0KX0gZ29uZS4gU3BpbiBhZ2FpbiFgOwogICAgICAgIHNl\ndEJhbGFuY2Uoci5iYWxhbmNlKTsgJCgnc3BpbkJ0bicpLmRpc2FibGVkID0gZmFsc2U7CiAgICAgIH0KICAgIH0sIG1zKSk7CiAg\nfSBjYXRjaChlKXsKICAgIHRpbWVycy5mb3JFYWNoKGNsZWFySW50ZXJ2YWwpOwogICAgWzAsMSwyXS5mb3JFYWNoKGkgPT4gJCgn\ncmVlbCcraSkuY2xhc3NMaXN0LnJlbW92ZSgnc3Bpbm5pbmcnKSk7CiAgICAkKCdzbG90UmVzdWx0JykudGV4dENvbnRlbnQgPSBl\nLm1lc3NhZ2U7ICQoJ3NwaW5CdG4nKS5kaXNhYmxlZCA9IGZhbHNlOwogIH0KfTsKCi8qIC0tLS0tLS0tLS0gQmxhY2tqYWNrIC0t\nLS0tLS0tLS0gKi8KZnVuY3Rpb24gcmVuZGVyQ2FyZHMoZWwsIGhhbmQpewogIGVsLmlubmVySFRNTCA9IGhhbmQubWFwKChjLCBp\nKSA9PiB7CiAgICBjb25zdCB0aWx0ID0gKChpICogMzcpICUgNykgLSAzLCBkZWxheSA9IHJlZHVjZWQgPyAwIDogaSAqIDE0MDsK\nICAgIGlmIChjLnJhbmsgPT09ICc/JykgcmV0dXJuIGA8ZGl2IGNsYXNzPSJwY2FyZCBiYWNrIiBzdHlsZT0iLS10aWx0OiR7dGls\ndH1kZWc7YW5pbWF0aW9uLWRlbGF5OiR7ZGVsYXl9bXMiPjxzcGFuIGNsYXNzPSJwaXAiPuKZoDwvc3Bhbj48L2Rpdj5gOwogICAg\nY29uc3QgcmVkID0gJ+KZpeKZpicuaW5jbHVkZXMoYy5zdWl0KSA/ICcgcmVkJyA6ICcnOwogICAgcmV0dXJuIGA8ZGl2IGNsYXNz\nPSJwY2FyZCR7cmVkfSIgc3R5bGU9Ii0tdGlsdDoke3RpbHR9ZGVnO2FuaW1hdGlvbi1kZWxheToke2RlbGF5fW1zIj4KICAgICAg\nPHNwYW4gY2xhc3M9ImNvcm5lciI+JHtjLnJhbmt9PGJyPiR7Yy5zdWl0fTwvc3Bhbj48c3BhbiBjbGFzcz0icGlwIj4ke2Muc3Vp\ndH08L3NwYW4+CiAgICAgIDxzcGFuIGNsYXNzPSJjb3JuZXIgYnIiPiR7Yy5yYW5rfTxicj4ke2Muc3VpdH08L3NwYW4+PC9kaXY+\nYDsKICB9KS5qb2luKCcnKTsKfQpmdW5jdGlvbiByZW5kZXJDaGlwU3RhY2soKXsKICBjb25zdCBiZXQgPSBNYXRoLm1heCgwLCBw\nYXJzZUZsb2F0KCQoJ2JqQmV0JykudmFsdWUpIHx8IDApOwogIGNvbnN0IGRlbm9tcyA9IFtbMTAwLCcjN2UyMmNlJ10sWzI1LCcj\nMTU4MDNkJ10sWzUsJyMxZDRlZDgnXSxbMSwnI2I5MWMxYyddXTsKICBsZXQgbGVmdCA9IE1hdGguZmxvb3IoYmV0KSwgaHRtbCA9\nICcnOwogIGZvciAoY29uc3QgW3YsIGNvbF0gb2YgZGVub21zKXsKICAgIGNvbnN0IG4gPSBNYXRoLm1pbig2LCBNYXRoLmZsb29y\nKGxlZnQgLyB2KSk7IGxlZnQgLT0gTWF0aC5mbG9vcihsZWZ0IC8gdikgKiB2OwogICAgaWYgKCFuKSBjb250aW51ZTsKICAgIGh0\nbWwgKz0gYDxkaXYgY2xhc3M9InN0YWNrIiBzdHlsZT0iaGVpZ2h0OiR7NDYgKyAobi0xKSo3fXB4Ij5gICsKICAgICAgQXJyYXku\nZnJvbSh7bGVuZ3RoOm59LCAoXyxrKSA9PiBgPGkgc3R5bGU9ImJvdHRvbToke2sqN31weDtiYWNrZ3JvdW5kOnJhZGlhbC1ncmFk\naWVudChjaXJjbGUgYXQgMzUlIDMwJSwjZmZmZmZmNTUsdHJhbnNwYXJlbnQgNDUlKSwke2NvbH0iPjwvaT5gKS5qb2luKCcnKSAr\nCiAgICAgIGA8YiBzdHlsZT0iYm90dG9tOiR7KG4tMSkqNyArIDE1fXB4Ij4kJHt2fTwvYj48L2Rpdj5gOwogIH0KICAkKCdjaGlw\nU3RhY2snKS5pbm5lckhUTUwgPSBodG1sIHx8ICc8c3BhbiBjbGFzcz0ic21hbGwiPnlvdXIgY2hpcHM8L3NwYW4+JzsKfQokKCdi\nakJldCcpLmFkZEV2ZW50TGlzdGVuZXIoJ2lucHV0JywgcmVuZGVyQ2hpcFN0YWNrKTsgcmVuZGVyQ2hpcFN0YWNrKCk7CmZ1bmN0\naW9uIGJqUmVuZGVyKHIpewogIHJlbmRlckNhcmRzKCQoJ3BsYXllckNhcmRzJyksIHIucGxheWVySGFuZCk7CiAgcmVuZGVyQ2Fy\nZHMoJCgnZGVhbGVyQ2FyZHMnKSwgci5kZWFsZXJIYW5kKTsKICAkKCdwbGF5ZXJWYWx1ZScpLnRleHRDb250ZW50ID0gci5wbGF5\nZXJWYWx1ZTsKICAkKCdkZWFsZXJWYWx1ZScpLnRleHRDb250ZW50ID0gci5kZWFsZXJWYWx1ZSA9PT0gbnVsbCA/ICc/JyA6IHIu\nZGVhbGVyVmFsdWU7CiAgY29uc3QgaW5IYW5kID0gIXIuZmluaXNoZWQ7CiAgJCgnZGVhbEJ0bicpLmNsYXNzTGlzdC50b2dnbGUo\nJ2hpZGRlbicsIGluSGFuZCk7CiAgJCgnaGl0QnRuJykuY2xhc3NMaXN0LnRvZ2dsZSgnaGlkZGVuJywgIWluSGFuZCk7CiAgJCgn\nc3RhbmRCdG4nKS5jbGFzc0xpc3QudG9nZ2xlKCdoaWRkZW4nLCAhaW5IYW5kKTsKICAkKCdkb3VibGVCdG4nKS5jbGFzc0xpc3Qu\ndG9nZ2xlKCdoaWRkZW4nLCAhaW5IYW5kIHx8IHIucGxheWVySGFuZC5sZW5ndGggIT09IDIpOwogIGlmIChyLmJhbGFuY2UgIT09\nIHVuZGVmaW5lZCkgc2V0QmFsYW5jZShyLmJhbGFuY2UpOwogICQoJ2JqUmVzdWx0JykuY2xhc3NMaXN0LnJlbW92ZSgnd2luJyk7\nCiAgaWYgKHIuZmluaXNoZWQpIHsKICAgIGNvbnN0IG1zZ3MgPSB7IHdpbjpg8J+OiSBZb3Ugd2luICR7Zm10KHIucGF5b3V0KX0h\nYCwgYmxhY2tqYWNrOmDwn4OPIEJMQUNLSkFDSyEgWW91IHdpbiAke2ZtdChyLnBheW91dCl9IWAsCiAgICAgIHB1c2g6J1B1c2gg\n4oCUIHlvdXIgYmV0IGlzIHJldHVybmVkLicsIGxvc2U6J0RlYWxlciB3aW5zLicsIGJ1c3Q6J0J1c3QhIERlYWxlciB3aW5zLics\nCiAgICAgICdkZWFsZXItYmxhY2tqYWNrJzonRGVhbGVyIGhhcyBibGFja2phY2suJyB9OwogICAgJCgnYmpSZXN1bHQnKS50ZXh0\nQ29udGVudCA9IG1zZ3Nbci5vdXRjb21lXSB8fCByLm91dGNvbWU7CiAgICBpZiAoci5vdXRjb21lID09PSAnd2luJyB8fCByLm91\ndGNvbWUgPT09ICdibGFja2phY2snKXsKICAgICAgJCgnYmpSZXN1bHQnKS5jbGFzc0xpc3QuYWRkKCd3aW4nKTsgY2VsZWJyYXRl\nKCQoJ3RhYi1ibGFja2phY2snKSk7CiAgICB9CiAgfSBlbHNlICQoJ2JqUmVzdWx0JykudGV4dENvbnRlbnQgPSAnSGl0LCBzdGFu\nZCwgb3IgZG91YmxlPyc7Cn0KYXN5bmMgZnVuY3Rpb24gYmpBY3Rpb24ocGF0aCwgYm9keSl7CiAgdHJ5IHsgYmpSZW5kZXIoYXdh\naXQgYXBpKHBhdGgsIGJvZHkgfHwge30pKTsgfQogIGNhdGNoKGUpeyAkKCdialJlc3VsdCcpLnRleHRDb250ZW50ID0gZS5tZXNz\nYWdlOyB9Cn0KJCgnZGVhbEJ0bicpLm9uY2xpY2sgPSAoKSA9PiB7IGNvbnN0IGJldCA9IHRvQ3JlZGl0cygkKCdiakJldCcpLnZh\nbHVlKTsgaWYgKGJldCA+PSAxKSBiakFjdGlvbignL2FwaS9nYW1lcy9ibGFja2phY2svc3RhcnQnLCB7IGJldCB9KTsgfTsKJCgn\naGl0QnRuJykub25jbGljayA9ICgpID0+IGJqQWN0aW9uKCcvYXBpL2dhbWVzL2JsYWNramFjay9oaXQnKTsKJCgnc3RhbmRCdG4n\nKS5vbmNsaWNrID0gKCkgPT4gYmpBY3Rpb24oJy9hcGkvZ2FtZXMvYmxhY2tqYWNrL3N0YW5kJyk7CiQoJ2RvdWJsZUJ0bicpLm9u\nY2xpY2sgPSAoKSA9PiBiakFjdGlvbignL2FwaS9nYW1lcy9ibGFja2phY2svZG91YmxlJyk7CgovKiAtLS0tLS0tLS0tIFJvdWxl\ndHRlIC0tLS0tLS0tLS0gKi8KY29uc3QgV0hFRUxfT1JERVIgPSBbMCwzMiwxNSwxOSw0LDIxLDIsMjUsMTcsMzQsNiwyNywxMywz\nNiwxMSwzMCw4LDIzLDEwLDUsMjQsMTYsMzMsMSwyMCwxNCwzMSw5LDIyLDE4LDI5LDcsMjgsMTIsMzUsMywyNl07CmNvbnN0IFJF\nRFMgPSBuZXcgU2V0KFsxLDMsNSw3LDksMTIsMTQsMTYsMTgsMTksMjEsMjMsMjUsMjcsMzAsMzIsMzQsMzZdKTsKY29uc3QgY29s\nb3JPZiA9IG4gPT4gbiA9PT0gMCA/ICdncmVlbicgOiAoUkVEUy5oYXMobikgPyAncmVkJyA6ICdibGFjaycpOwooZnVuY3Rpb24g\nYnVpbGRXaGVlbCgpewogIGNvbnN0IGN4ID0gMjAwLCBjeSA9IDIwMCwgUiA9IDE5NiwgckluID0gMTE4LCBzdGVwID0gMzYwIC8g\nMzc7CiAgY29uc3QgcHQgPSAociwgZGVnKSA9PiB7IGNvbnN0IGEgPSAoZGVnIC0gOTApICogTWF0aC5QSSAvIDE4MDsgcmV0dXJu\nIFtjeCArIHIqTWF0aC5jb3MoYSksIGN5ICsgcipNYXRoLnNpbihhKV07IH07CiAgbGV0IHN2ZyA9ICcnOwogIFdIRUVMX09SREVS\nLmZvckVhY2goKG4sIGkpID0+IHsKICAgIGNvbnN0IGEwID0gaSpzdGVwIC0gc3RlcC8yLCBhMSA9IGkqc3RlcCArIHN0ZXAvMjsK\nICAgIGNvbnN0IFt4MCx5MF0gPSBwdChSLGEwKSwgW3gxLHkxXSA9IHB0KFIsYTEpLCBbeDIseTJdID0gcHQockluLGExKSwgW3gz\nLHkzXSA9IHB0KHJJbixhMCk7CiAgICBjb25zdCBmaWxsID0gY29sb3JPZihuKSA9PT0gJ3JlZCcgPyAnI2JlMTIzYycgOiBjb2xv\nck9mKG4pID09PSAnZ3JlZW4nID8gJyMxNTgwM2QnIDogJyMxMTE4MjcnOwogICAgc3ZnICs9IGA8cGF0aCBkPSJNJHt4MH0gJHt5\nMH0gQSR7Un0gJHtSfSAwIDAgMSAke3gxfSAke3kxfSBMJHt4Mn0gJHt5Mn0gQSR7cklufSAke3JJbn0gMCAwIDAgJHt4M30gJHt5\nM30gWiIKICAgICAgZmlsbD0iJHtmaWxsfSIgc3Ryb2tlPSIjZmZkMzRkIiBzdHJva2Utd2lkdGg9IjEuNCIvPmA7CiAgICBjb25z\ndCBbdHgsdHldID0gcHQoKFIrckluKS8yICsgOCwgaSpzdGVwKTsKICAgIHN2ZyArPSBgPHRleHQgeD0iJHt0eH0iIHk9IiR7dHl9\nIiBmaWxsPSIjZmZmIiBmb250LXNpemU9IjE3IiBmb250LXdlaWdodD0iODAwIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIgogICAgICBk\nb21pbmFudC1iYXNlbGluZT0ibWlkZGxlIiB0cmFuc2Zvcm09InJvdGF0ZSgke2kqc3RlcH0gJHt0eH0gJHt0eX0pIj4ke259PC90\nZXh0PmA7CiAgICBjb25zdCBbcHgscHldID0gcHQockluIC0gMTIsIGkqc3RlcCk7CiAgICBzdmcgKz0gYDxjaXJjbGUgY3g9IiR7\ncHh9IiBjeT0iJHtweX0iIHI9IjQiIGZpbGw9IiNmZGU2OGEiLz5gOwogIH0pOwogICQoJ3doZWVsUm90b3InKS5pbm5lckhUTUwg\nPSBzdmc7Cn0pKCk7Ci8qIEJldHRpbmcgYm9hcmQgKi8KJCgnbnVtR3JpZCcpLmlubmVySFRNTCA9IEFycmF5LmZyb20oe2xlbmd0\naDozN30sIChfLG4pID0+CiAgYDxidXR0b24gdHlwZT0iYnV0dG9uIiBjbGFzcz0ibnVtICR7Y29sb3JPZihuKX0iIGRhdGEtbnVt\nPSIke259Ij4ke259PC9idXR0b24+YCkuam9pbignJyk7CmNvbnN0IE9VVFNJREUgPSBbWydyZWQnLCfwn5S0IFJlZCddLFsnYmxh\nY2snLCfimqsgQmxhY2snXSxbJ2V2ZW4nLCdFdmVuJ10sWydvZGQnLCdPZGQnXSwKICBbJ2xvdycsJzHigJMxOCddLFsnaGlnaCcs\nJzE54oCTMzYnXSxbJ2RvemVuOjEnLCcxc3QgMTInXSxbJ2RvemVuOjInLCcybmQgMTInXSxbJ2RvemVuOjMnLCczcmQgMTInXV07\nCiQoJ291dHNpZGVCZXRzJykuaW5uZXJIVE1MID0gT1VUU0lERS5tYXAoKFt2LGxhYmVsXSkgPT4KICBgPGJ1dHRvbiB0eXBlPSJi\ndXR0b24iIGRhdGEtY2hvaWNlPSIke3Z9Ij4ke2xhYmVsfTwvYnV0dG9uPmApLmpvaW4oJycpOwpmdW5jdGlvbiBzeW5jQm9hcmQo\nKXsKICBjb25zdCBjaG9pY2UgPSAkKCdyb3VsZXR0ZUNob2ljZScpLnZhbHVlOwogICQoJ3JvdWxldHRlTnVtYmVyV3JhcCcpLmNs\nYXNzTGlzdC50b2dnbGUoJ2hpZGRlbicsIGNob2ljZSAhPT0gJ251bWJlcicpOwogIGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwo\nJyNudW1HcmlkIC5udW0nKS5mb3JFYWNoKGIgPT4KICAgIGIuY2xhc3NMaXN0LnRvZ2dsZSgnc2VsJywgY2hvaWNlID09PSAnbnVt\nYmVyJyAmJiArYi5kYXRhc2V0Lm51bSA9PT0gcGFyc2VJbnQoJCgncm91bGV0dGVOdW1iZXInKS52YWx1ZSwgMTApKSk7CiAgZG9j\ndW1lbnQucXVlcnlTZWxlY3RvckFsbCgnI291dHNpZGVCZXRzIGJ1dHRvbicpLmZvckVhY2goYiA9PgogICAgYi5jbGFzc0xpc3Qu\ndG9nZ2xlKCdzZWwnLCBiLmRhdGFzZXQuY2hvaWNlID09PSBjaG9pY2UpKTsKfQpkb2N1bWVudC5xdWVyeVNlbGVjdG9yQWxsKCcj\nbnVtR3JpZCAubnVtJykuZm9yRWFjaChiID0+IGIub25jbGljayA9ICgpID0+IHsKICAkKCdyb3VsZXR0ZUNob2ljZScpLnZhbHVl\nID0gJ251bWJlcic7ICQoJ3JvdWxldHRlTnVtYmVyJykudmFsdWUgPSBiLmRhdGFzZXQubnVtOyBzeW5jQm9hcmQoKTsKfSk7CmRv\nY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoJyNvdXRzaWRlQmV0cyBidXR0b24nKS5mb3JFYWNoKGIgPT4gYi5vbmNsaWNrID0gKCkg\nPT4gewogICQoJ3JvdWxldHRlQ2hvaWNlJykudmFsdWUgPSBiLmRhdGFzZXQuY2hvaWNlOyBzeW5jQm9hcmQoKTsKfSk7CiQoJ3Jv\ndWxldHRlQ2hvaWNlJykub25jaGFuZ2UgPSBzeW5jQm9hcmQ7CiQoJ3JvdWxldHRlTnVtYmVyJykuYWRkRXZlbnRMaXN0ZW5lcign\naW5wdXQnLCBzeW5jQm9hcmQpOwpzeW5jQm9hcmQoKTsKCmxldCB3aGVlbEFuZ2xlID0gMDsKJCgncm91bGV0dGVCdG4nKS5vbmNs\naWNrID0gYXN5bmMgKCkgPT4gewogIGNvbnN0IGJldCA9IHRvQ3JlZGl0cygkKCdyb3VsZXR0ZUJldCcpLnZhbHVlKTsKICBpZiAo\nIWJldCB8fCBiZXQgPCAxKSByZXR1cm4gJCgncm91bGV0dGVSZXN1bHQnKS50ZXh0Q29udGVudCA9ICdFbnRlciBhIGJldC4nOwog\nIGNvbnN0IHJhdyA9ICQoJ3JvdWxldHRlQ2hvaWNlJykudmFsdWU7CiAgY29uc3QgY2hvaWNlID0gcmF3ID09PSAnbnVtYmVyJyA/\nIHsgdHlwZTonbnVtYmVyJywgdmFsdWU6IHBhcnNlSW50KCQoJ3JvdWxldHRlTnVtYmVyJykudmFsdWUsIDEwKSB9CiAgICA6IHJh\ndy5zdGFydHNXaXRoKCdkb3plbjonKSA/IHsgdHlwZTonZG96ZW4nLCB2YWx1ZTogcGFyc2VJbnQocmF3LnNwbGl0KCc6JylbMV0s\nIDEwKSB9CiAgICA6IHsgdHlwZTogcmF3IH07CiAgJCgncm91bGV0dGVCdG4nKS5kaXNhYmxlZCA9IHRydWU7CiAgJCgncm91bGV0\ndGVSZXN1bHQnKS5jbGFzc0xpc3QucmVtb3ZlKCd3aW4nKTsKICAkKCdyb3VsZXR0ZVJlc3VsdCcpLnRleHRDb250ZW50ID0gJ05v\nIG1vcmUgYmV0c+KApiBzcGlubmluZyEnOwogIGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoJyNudW1HcmlkIC5udW0nKS5mb3JF\nYWNoKGIgPT4gYi5jbGFzc0xpc3QucmVtb3ZlKCdoaXQnKSk7CiAgdHJ5IHsKICAgIGNvbnN0IHIgPSBhd2FpdCBhcGkoJy9hcGkv\nZ2FtZXMvcm91bGV0dGUnLCB7IGJldCwgY2hvaWNlIH0pOwogICAgY29uc3QgaWR4ID0gV0hFRUxfT1JERVIuaW5kZXhPZihyLm51\nbWJlciksIHN0ZXAgPSAzNjAgLyAzNzsKICAgIGNvbnN0IHRhcmdldE1vZCA9ICgoLShpZHggKiBzdGVwKSkgJSAzNjAgKyAzNjAp\nICUgMzYwOwogICAgY29uc3QgY3VycmVudE1vZCA9ICgod2hlZWxBbmdsZSAlIDM2MCkgKyAzNjApICUgMzYwOwogICAgY29uc3Qg\nZGVsdGEgPSAoKHRhcmdldE1vZCAtIGN1cnJlbnRNb2QpICsgMzYwKSAlIDM2MDsKICAgIHdoZWVsQW5nbGUgKz0gKHJlZHVjZWQg\nPyAwIDogMzYwICogNikgKyBkZWx0YTsKICAgIGNvbnN0IGR1ciA9IHJlZHVjZWQgPyA2MCA6IDQzMDA7CiAgICBjb25zdCByb3Rv\nciA9ICQoJ3doZWVsUm90b3InKTsKICAgIHJvdG9yLnN0eWxlLnRyYW5zaXRpb24gPSBgdHJhbnNmb3JtICR7ZHVyfW1zIGN1Ymlj\nLWJlemllciguMTIsLjc1LC4wOCwxKWA7CiAgICByb3Rvci5zdHlsZS50cmFuc2Zvcm0gPSBgcm90YXRlKCR7d2hlZWxBbmdsZX1k\nZWcpYDsKICAgIGlmICghcmVkdWNlZCkgJCgnYmFsbFRyYWNrJykuYW5pbWF0ZSgKICAgICAgW3t0cmFuc2Zvcm06J3JvdGF0ZSgw\nZGVnKSd9LHt0cmFuc2Zvcm06J3JvdGF0ZSgtMTQ0MGRlZyknfV0sCiAgICAgIHtkdXJhdGlvbjpkdXIsIGVhc2luZzonY3ViaWMt\nYmV6aWVyKC4xMiwuNzUsLjA4LDEpJ30pOwogICAgc2V0VGltZW91dCgoKSA9PiB7CiAgICAgICQoJ3doZWVsQ2VudGVyJykudGV4\ndENvbnRlbnQgPSByLm51bWJlcjsKICAgICAgY29uc3QgY2VsbCA9IGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3IoYCNudW1HcmlkIC5u\ndW1bZGF0YS1udW09IiR7ci5udW1iZXJ9Il1gKTsKICAgICAgaWYgKGNlbGwpIGNlbGwuY2xhc3NMaXN0LmFkZCgnaGl0Jyk7CiAg\nICAgIGlmIChyLnBheW91dCA+IDApewogICAgICAgICQoJ3JvdWxldHRlUmVzdWx0JykuY2xhc3NMaXN0LmFkZCgnd2luJyk7IGNl\nbGVicmF0ZSgkKCd0YWItcm91bGV0dGUnKSk7CiAgICAgICAgJCgncm91bGV0dGVSZXN1bHQnKS50ZXh0Q29udGVudCA9IGDwn46J\nICR7ci5udW1iZXJ9ICR7ci5jb2xvcn0g4oCUIHlvdSB3aW4gJHtmbXQoci5wYXlvdXQpfSBwbGF5IG1vbmV5IWA7CiAgICAgIH0g\nZWxzZSAkKCdyb3VsZXR0ZVJlc3VsdCcpLnRleHRDb250ZW50ID0gYCR7ci5udW1iZXJ9ICR7ci5jb2xvcn0g4oCUIG5vIHdpbiB0\naGlzIHRpbWUuYDsKICAgICAgc2V0QmFsYW5jZShyLmJhbGFuY2UpOyAkKCdyb3VsZXR0ZUJ0bicpLmRpc2FibGVkID0gZmFsc2U7\nCiAgICB9LCBkdXIgKyA2MCk7CiAgfSBjYXRjaChlKXsgJCgncm91bGV0dGVSZXN1bHQnKS50ZXh0Q29udGVudCA9IGUubWVzc2Fn\nZTsgJCgncm91bGV0dGVCdG4nKS5kaXNhYmxlZCA9IGZhbHNlOyB9Cn07CgovKiAtLS0tLS0tLS0tIExlYWRlcmJvYXJkIC0tLS0t\nLS0tLS0gKi8KYXN5bmMgZnVuY3Rpb24gbG9hZExlYWRlcmJvYXJkKCl7CiAgdHJ5IHsKICAgIGNvbnN0IHsgbGVhZGVyYm9hcmQg\nfSA9IGF3YWl0IGFwaSgnL2FwaS9sZWFkZXJib2FyZCcpOwogICAgY29uc3QgbWVkYWxzID0gWyfwn6WHJywn8J+liCcsJ/CfpYkn\nXTsKICAgICQoJ2xlYWRlcmJvYXJkQm9keScpLmlubmVySFRNTCA9IGxlYWRlcmJvYXJkLm1hcChyID0+IGA8dHIke3IuaXNZb3Ug\nPyAnIHN0eWxlPSJiYWNrZ3JvdW5kOnJnYmEoMjU1LDIxMSw3NywuMTQpIicgOiAnJ30+CiAgICAgIDx0ZD4ke21lZGFsc1tyLnJh\nbmstMV0gfHwgci5yYW5rfTwvdGQ+PHRkPjxzdHJvbmc+JHtyLnVzZXJuYW1lfTwvc3Ryb25nPiR7ci5pc1lvdSA/ICcgKHlvdSkn\nIDogJyd9PC90ZD4KICAgICAgPHRkPiR7Zm10KHIuY3JlZGl0cyl9PC90ZD48dGQ+JHtyLmJpZ2dlc3RXaW4gPiAwID8gZm10KHIu\nYmlnZ2VzdFdpbikgOiAn4oCUJ308L3RkPjwvdHI+YCkuam9pbignJykKICAgICAgfHwgJzx0cj48dGQgY29sc3Bhbj0iNCI+Tm8g\ncGxheWVycyB5ZXQuPC90ZD48L3RyPic7CiAgfSBjYXRjaChlKXsgJCgnbGVhZGVyYm9hcmRCb2R5JykuaW5uZXJIVE1MID0gYDx0\ncj48dGQgY29sc3Bhbj0iNCI+JHtlLm1lc3NhZ2V9PC90ZD48L3RyPmA7IH0KfQoKLyogLS0tLS0tLS0tLSBBZG1pbiAtLS0tLS0t\nLS0tICovCmFzeW5jIGZ1bmN0aW9uIGxvYWRBZG1pbigpewogIHRyeSB7CiAgICBjb25zdCBzZXR0aW5ncyA9IGF3YWl0IGFwaSgn\nL2FwaS9hZG1pbi9zZXR0aW5ncycpOwogICAgJCgnc3RhcnRpbmdBbW91bnQnKS52YWx1ZSA9IChzZXR0aW5ncy5zdGFydGluZ0Ny\nZWRpdHMvMTAwKS50b0ZpeGVkKDIpOwogICAgY29uc3QgeyBwbGF5ZXJzIH0gPSBhd2FpdCBhcGkoJy9hcGkvYWRtaW4vcGxheWVy\ncycpOwogICAgJCgncGxheWVyc0JvZHknKS5pbm5lckhUTUwgPSBwbGF5ZXJzLm1hcChwID0+IGA8dHI+CiAgICAgIDx0ZD48c3Ry\nb25nPiR7cC51c2VybmFtZX08L3N0cm9uZz48YnI+PHNwYW4gY2xhc3M9InNtYWxsIj5qb2luZWQgJHtTdHJpbmcocC5jcmVhdGVk\nX2F0KS5zbGljZSgwLDEwKX08L3NwYW4+PC90ZD4KICAgICAgPHRkPiR7cC5yb2xlfTwvdGQ+PHRkPiR7Zm10KHAuY3JlZGl0cyl9\nPC90ZD48dGQ+JHtwLmRpc2FibGVkID8gJ/CfmqsgZGlzYWJsZWQnIDogJ+KchSBhY3RpdmUnfTwvdGQ+CiAgICAgIDx0ZD48aW5w\ndXQgaWQ9ImFkai0ke3AuaWR9IiB0eXBlPSJudW1iZXIiIHN0ZXA9IjAuMjUiIHBsYWNlaG9sZGVyPSIwLjAwIj48L3RkPgogICAg\nICA8dGQ+CiAgICAgICAgPGJ1dHRvbiBvbmNsaWNrPSJhZGp1c3QoJHtwLmlkfSwxKSI+KyBBZGQ8L2J1dHRvbj4KICAgICAgICA8\nYnV0dG9uIG9uY2xpY2s9ImFkanVzdCgke3AuaWR9LC0xKSI+4oiSIFRha2U8L2J1dHRvbj4KICAgICAgICA8YnV0dG9uIGNsYXNz\nPSJnaG9zdCIgb25jbGljaz0ic2V0RXhhY3QoJHtwLmlkfSkiPlNldCBleGFjdDwvYnV0dG9uPgogICAgICAgIDxidXR0b24gY2xh\nc3M9IiR7cC5kaXNhYmxlZCA/ICdnaG9zdCcgOiAnZGFuZ2VyJ30iIG9uY2xpY2s9InRvZ2dsZVBsYXllcigke3AuaWR9KSI+JHtw\nLmRpc2FibGVkID8gJ0VuYWJsZScgOiAnRGlzYWJsZSd9PC9idXR0b24+CiAgICAgIDwvdGQ+PC90cj5gKS5qb2luKCcnKTsKICB9\nIGNhdGNoKGUpeyAkKCdhZG1pbk1zZycpLnRleHRDb250ZW50ID0gZS5tZXNzYWdlOyB9Cn0KYXN5bmMgZnVuY3Rpb24gYWRqdXN0\nKGlkLCBzaWduKXsKICBjb25zdCBhbW91bnQgPSB0b0NyZWRpdHMoZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2Fkai0nK2lkKS52\nYWx1ZSk7CiAgaWYgKCFhbW91bnQpIHJldHVybiAkKCdhZG1pbk1zZycpLnRleHRDb250ZW50ID0gJ0VudGVyIGFuIGFtb3VudCBm\naXJzdC4nOwogIHRyeSB7IGNvbnN0IHIgPSBhd2FpdCBhcGkoYC9hcGkvYWRtaW4vcGxheWVycy8ke2lkfS9jcmVkaXRzYCwgeyBk\nZWx0YTogc2lnbiAqIGFtb3VudCB9KTsKICAgICQoJ2FkbWluTXNnJykudGV4dENvbnRlbnQgPSBgJHtyLnBsYXllci51c2VybmFt\nZX0gbm93IGhhcyAke2ZtdChyLmJhbGFuY2UpfS5gOyBsb2FkQWRtaW4oKTsKICAgIGlmIChtZSAmJiByLnBsYXllci5pZCA9PT0g\nbWUuaWQpIHNldEJhbGFuY2Uoci5iYWxhbmNlKTsKICB9IGNhdGNoKGUpeyAkKCdhZG1pbk1zZycpLnRleHRDb250ZW50ID0gZS5t\nZXNzYWdlOyB9Cn0KYXN5bmMgZnVuY3Rpb24gc2V0RXhhY3QoaWQpewogIGNvbnN0IGFtb3VudCA9IHRvQ3JlZGl0cyhkb2N1bWVu\ndC5nZXRFbGVtZW50QnlJZCgnYWRqLScraWQpLnZhbHVlKTsKICBpZiAoaXNOYU4oYW1vdW50KSB8fCBhbW91bnQgPCAwKSByZXR1\ncm4gJCgnYWRtaW5Nc2cnKS50ZXh0Q29udGVudCA9ICdFbnRlciB0aGUgZXhhY3QgYmFsYW5jZSBmaXJzdC4nOwogIHRyeSB7IGNv\nbnN0IHIgPSBhd2FpdCBhcGkoYC9hcGkvYWRtaW4vcGxheWVycy8ke2lkfS9jcmVkaXRzYCwgeyBzZXQ6IGFtb3VudCB9KTsKICAg\nICQoJ2FkbWluTXNnJykudGV4dENvbnRlbnQgPSBgJHtyLnBsYXllci51c2VybmFtZX0gc2V0IHRvICR7Zm10KHIuYmFsYW5jZSl9\nLmA7IGxvYWRBZG1pbigpOwogICAgaWYgKG1lICYmIHIucGxheWVyLmlkID09PSBtZS5pZCkgc2V0QmFsYW5jZShyLmJhbGFuY2Up\nOwogIH0gY2F0Y2goZSl7ICQoJ2FkbWluTXNnJykudGV4dENvbnRlbnQgPSBlLm1lc3NhZ2U7IH0KfQphc3luYyBmdW5jdGlvbiB0\nb2dnbGVQbGF5ZXIoaWQpewogIHRyeSB7IGF3YWl0IGFwaShgL2FwaS9hZG1pbi9wbGF5ZXJzLyR7aWR9L3RvZ2dsZS1kaXNhYmxl\nZGAsIHt9KTsgbG9hZEFkbWluKCk7IH0KICBjYXRjaChlKXsgJCgnYWRtaW5Nc2cnKS50ZXh0Q29udGVudCA9IGUubWVzc2FnZTsg\nfQp9CiQoJ3NhdmVTdGFydGluZ0J0bicpLm9uY2xpY2sgPSBhc3luYyAoKSA9PiB7CiAgY29uc3QgYW1vdW50ID0gdG9DcmVkaXRz\nKCQoJ3N0YXJ0aW5nQW1vdW50JykudmFsdWUpOwogIHRyeSB7IGNvbnN0IHIgPSBhd2FpdCBhcGkoJy9hcGkvYWRtaW4vc2V0dGlu\nZ3MnLCB7IHN0YXJ0aW5nQ3JlZGl0czogYW1vdW50IH0pOwogICAgJCgnYWRtaW5Nc2cnKS50ZXh0Q29udGVudCA9IGBOZXcgcGxh\neWVycyB3aWxsIG5vdyBzdGFydCB3aXRoICR7Zm10KHIuc3RhcnRpbmdDcmVkaXRzKX0gaW4gcGxheSBtb25leS5gOwogIH0gY2F0\nY2goZSl7ICQoJ2FkbWluTXNnJykudGV4dENvbnRlbnQgPSBlLm1lc3NhZ2U7IH0KfTsKCi8qIFJlc3RvcmUgc2Vzc2lvbiAqLwph\ncGkoJy9hcGkvbWUnKS50aGVuKGQgPT4gc2hvd0FwcChkLnVzZXIpKS5jYXRjaCgoKSA9PiB7fSk7Cjwvc2NyaXB0Pgo8L2JvZHk+\nCjwvaHRtbD4K'.replace(/\n/g, ''), 'base64').toString('utf8');
function serveStatic(req, res, urlPath) {
  if (urlPath === '/' || urlPath === '/index.html') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(INDEX_HTML);
  }
  res.writeHead(404, { 'Content-Type': 'text/plain' });
  return res.end('Not found');
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;
  try {
    if (p === '/healthz') return sendJson(res, 200, { ok: true, database: USE_PG ? 'postgres' : 'sqlite' });
    if (!p.startsWith('/api/')) return serveStatic(req, res, p);

    if (p === '/api/signup' && req.method === 'POST') {
      const { username, password } = await readBody(req);
      if (!/^[A-Za-z0-9_]{3,24}$/.test(username || '')) return sendJson(res, 400, { error: 'Username must be 3-24 letters, numbers, or underscores.' });
      if (!password || password.length < 8) return sendJson(res, 400, { error: 'Password must be at least 8 characters.' });
      const taken = await one('SELECT id FROM users WHERE lower(username) = lower(?)', [username]);
      if (taken) return sendJson(res, 409, { error: 'That username is taken.' });
      const start = await startingCredits();
      const inserted = await one("INSERT INTO users (username, password_hash, role, credits) VALUES (?, ?, 'player', ?) RETURNING id",
        [username, hashPassword(password), start]);
      const user = await getUserById(inserted.id);
      await q('INSERT INTO transactions (user_id, delta, balance_after, reason) VALUES (?, ?, ?, ?)',
        [user.id, start, start, 'starting credits']);
      await createSession(res, user.id, req);
      return sendJson(res, 201, { user: publicUser(user) });
    }

    if (p === '/api/login' && req.method === 'POST') {
      if (loginRateLimited(req.socket.remoteAddress || 'unknown')) return sendJson(res, 429, { error: 'Too many login attempts. Try again in a few minutes.' });
      const { username, password } = await readBody(req);
      const row = await one('SELECT * FROM users WHERE lower(username) = lower(?)', [username || '']);
      if (!row || !verifyPassword(password || '', row.password_hash)) return sendJson(res, 401, { error: 'Wrong username or password.' });
      if (row.disabled) return sendJson(res, 403, { error: 'This account has been disabled by the administrator.' });
      await createSession(res, row.id, req);
      return sendJson(res, 200, { user: publicUser(row) });
    }

    if (p === '/api/logout' && req.method === 'POST') {
      const cookie = req.headers.cookie || '';
      const match = cookie.match(/(?:^|;\s*)dp_session=([a-f0-9]+)/);
      if (match) await q('DELETE FROM sessions WHERE token_hash = ?',
        [crypto.createHash('sha256').update(match[1]).digest('hex')]);
      res.setHeader('Set-Cookie', 'dp_session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0');
      return sendJson(res, 200, { ok: true });
    }

    const user = await currentUser(req);
    if (!user) return sendJson(res, 401, { error: 'Please log in.' });
    if (user.disabled) return sendJson(res, 403, { error: 'This account has been disabled by the administrator.' });

    if (p === '/api/me' && req.method === 'GET') return sendJson(res, 200, { user: publicUser(user) });

    if (p === '/api/leaderboard' && req.method === 'GET') {
      const rows = await q(`
        SELECT u.username, u.credits, COALESCE(MAX(t.delta), 0) AS biggest_win
        FROM users u
        LEFT JOIN transactions t
          ON t.user_id = u.id AND t.delta > 0
         AND (t.reason LIKE 'slots%' OR t.reason LIKE 'roulette%' OR t.reason LIKE 'blackjack%')
        WHERE u.disabled = 0
        GROUP BY u.id, u.username, u.credits
        ORDER BY u.credits DESC, lower(u.username) LIMIT 25`);
      return sendJson(res, 200, { leaderboard: rows.map((r, i) => ({
        rank: i + 1, username: r.username, credits: r.credits, biggestWin: r.biggest_win,
        isYou: r.username.toLowerCase() === user.username.toLowerCase(),
      })) });
    }

    if (p === '/api/games/slots' && req.method === 'POST') {
      const { bet } = await readBody(req);
      if (!validBet(bet, user)) return sendJson(res, 400, { error: 'Invalid bet (must be a whole number within your balance).' });
      return sendJson(res, 200, await playSlots(user, bet));
    }

    if (p === '/api/games/roulette' && req.method === 'POST') {
      const { bet, choice } = await readBody(req);
      if (!validBet(bet, user)) return sendJson(res, 400, { error: 'Invalid bet (must be a whole number within your balance).' });
      if (!choice || typeof choice.type !== 'string') return sendJson(res, 400, { error: 'Pick what to bet on.' });
      if (choice.type === 'number' && !(Number.isInteger(choice.value) && choice.value >= 0 && choice.value <= 36))
        return sendJson(res, 400, { error: 'Number bet must be 0-36.' });
      if (choice.type === 'dozen' && ![1, 2, 3].includes(choice.value))
        return sendJson(res, 400, { error: 'Dozen must be 1, 2, or 3.' });
      const result = await playRoulette(user, bet, choice);
      if (!result) return sendJson(res, 400, { error: 'Unknown bet type.' });
      return sendJson(res, 200, result);
    }

    if (p === '/api/games/blackjack/start' && req.method === 'POST') {
      const { bet } = await readBody(req);
      if (!validBet(bet, user)) return sendJson(res, 400, { error: 'Invalid bet (must be a whole number within your balance).' });
      if (await bjLoad(user.id)) return sendJson(res, 409, { error: 'Finish your current blackjack hand first.' });
      return sendJson(res, 200, await bjStart(user, bet));
    }
    if (p === '/api/games/blackjack/hit' && req.method === 'POST') {
      const game = await bjLoad(user.id);
      if (!game) return sendJson(res, 409, { error: 'No blackjack hand in progress.' });
      game.playerHand.push(game.deck.pop());
      if (handValue(game.playerHand) > 21) return sendJson(res, 200, await bjFinish(user, game, 'bust', 0));
      await bjSave(user.id, game);
      return sendJson(res, 200, bjView(game, false, { finished: false, balance: user.credits }));
    }
    if (p === '/api/games/blackjack/stand' && req.method === 'POST') {
      const game = await bjLoad(user.id);
      if (!game) return sendJson(res, 409, { error: 'No blackjack hand in progress.' });
      return sendJson(res, 200, await bjDealerPlay(user, game));
    }
    if (p === '/api/games/blackjack/double' && req.method === 'POST') {
      const game = await bjLoad(user.id);
      if (!game) return sendJson(res, 409, { error: 'No blackjack hand in progress.' });
      if (game.playerHand.length !== 2) return sendJson(res, 400, { error: 'You can only double on your first two cards.' });
      if (game.bet > user.credits - game.bet && game.bet * 2 > user.credits)
        return sendJson(res, 400, { error: 'Not enough credits to double.' });
      game.bet *= 2;
      game.playerHand.push(game.deck.pop());
      if (handValue(game.playerHand) > 21) return sendJson(res, 200, await bjFinish(user, game, 'bust', 0));
      return sendJson(res, 200, await bjDealerPlay(user, game));
    }

    // ---------- admin ----------
    if (p.startsWith('/api/admin/')) {
      if (user.role !== 'admin') return sendJson(res, 403, { error: 'Admin only.' });
      if (p === '/api/admin/players' && req.method === 'GET') {
        const players = (await q('SELECT id, username, role, credits, disabled, created_at FROM users ORDER BY lower(username)'))
          .map(u => ({ ...u, disabled: !!u.disabled }));
        return sendJson(res, 200, { players });
      }
      const creditMatch = p.match(/^\/api\/admin\/players\/(\d+)\/credits$/);
      if (creditMatch && req.method === 'POST') {
        const targetId = parseInt(creditMatch[1], 10);
        const target = await getUserById(targetId);
        if (!target) return sendJson(res, 404, { error: 'Player not found.' });
        const body = await readBody(req);
        let balance = null;
        if (Number.isInteger(body.set) && body.set >= 0) {
          balance = await setCredits(targetId, body.set, `admin ${user.username} set balance`);
        } else if (Number.isInteger(body.delta) && body.delta !== 0) {
          balance = await adjustCredits(targetId, body.delta, `admin ${user.username} ${body.delta > 0 ? 'added' : 'removed'} credits`);
          if (balance === null) return sendJson(res, 400, { error: 'That would take the balance below zero. Use "set" to zero it out.' });
        } else {
          return sendJson(res, 400, { error: 'Send a whole-number "delta" (add/remove) or "set" (exact balance).' });
        }
        return sendJson(res, 200, { player: publicUser(await getUserById(targetId)), balance });
      }
      const toggleMatch = p.match(/^\/api\/admin\/players\/(\d+)\/toggle-disabled$/);
      if (toggleMatch && req.method === 'POST') {
        const targetId = parseInt(toggleMatch[1], 10);
        const target = await getUserById(targetId);
        if (!target) return sendJson(res, 404, { error: 'Player not found.' });
        if (target.id === user.id) return sendJson(res, 400, { error: 'You cannot disable your own admin account.' });
        await q('UPDATE users SET disabled = ? WHERE id = ?', [target.disabled ? 0 : 1, targetId]);
        if (!target.disabled) await q('DELETE FROM sessions WHERE user_id = ?', [targetId]);
        return sendJson(res, 200, { player: publicUser(await getUserById(targetId)) });
      }
      const historyMatch = p.match(/^\/api\/admin\/players\/(\d+)\/history$/);
      if (historyMatch && req.method === 'GET') {
        const rows = await q('SELECT delta, balance_after, reason, created_at FROM transactions WHERE user_id = ? ORDER BY id DESC LIMIT 50',
          [parseInt(historyMatch[1], 10)]);
        return sendJson(res, 200, { history: rows });
      }
      if (p === '/api/admin/settings' && req.method === 'GET') {
        return sendJson(res, 200, { startingCredits: await startingCredits() });
      }
      if (p === '/api/admin/settings' && req.method === 'POST') {
        const body = await readBody(req);
        if (!Number.isInteger(body.startingCredits) || body.startingCredits < 0 || body.startingCredits > 100000000)
          return sendJson(res, 400, { error: 'Starting amount must be a whole number of credits (100 credits = $1.00 play money).' });
        await q("INSERT INTO settings (key, value) VALUES ('starting_credits', ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
          [String(body.startingCredits)]);
        return sendJson(res, 200, { startingCredits: await startingCredits() });
      }
      return sendJson(res, 404, { error: 'Not found.' });
    }

    return sendJson(res, 404, { error: 'Not found.' });
  } catch (err) {
    console.error(err);
    return sendJson(res, 500, { error: 'Something went wrong on the server.' });
  }
});

initDb()
  .then(seedAdmin)
  .then(() => {
    server.listen(PORT, () => {
      console.log(`[dixie-palace] The Dixie Palace listening on http://localhost:${PORT}`);
      console.log(`[dixie-palace] Database: ${USE_PG ? 'Postgres (DATABASE_URL)' : 'local SQLite (dev only)'}`);
      console.log('[dixie-palace] Entertainment only — credits have no cash value.');
    });
  })
  .catch((err) => {
    console.error('[dixie-palace] Failed to start:', err);
    process.exit(1);
  });
