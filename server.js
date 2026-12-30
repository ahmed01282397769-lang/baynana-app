'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const PUBLIC_DIR = path.join(__dirname, 'public');
const DATA_DIR = path.join(__dirname, 'data');
const UPLOAD_DIR = path.join(DATA_DIR, 'uploads');
const DB_PATH = path.join(DATA_DIR, 'db.json');

const MAX_JSON_BYTES = 10 * 1024 * 1024; // 10MB for base64 image uploads
const MAX_IMAGE_BYTES = 6 * 1024 * 1024; // 6MB decoded image cap
const ALLOWED_REACTIONS = new Set(['❤️', '😂', '🔥', '👍', '😮', '🥹']);
const ALLOWED_MIME = {
  'image/jpeg': 'jpg',
  'image/png': 'png',
  'image/webp': 'webp',
  'image/gif': 'gif'
};

fs.mkdirSync(UPLOAD_DIR, { recursive: true });

// ================================================================
// Persistent Atomic JSON Store
// ================================================================
function defaultDB() {
  return {
    room: null, // { code, passcodeHash, passcodeSalt, createdAt }
    members: [], // max 2: { id, name, avatar, color, pinHash, pinSalt, token, moodEmoji, moodText, moodUpdatedAt, lastSeenAt }
    messages: [], // { id, senderId, text, image, replyTo, reactions: { userId: emoji }, readBy: [userId], createdAt }
    moments: [], // { id, authorId, image, caption, likes: [userId], comments: [{ id, authorId, text, createdAt }], createdAt }
    listItems: [], // { id, text, category, done, createdBy, createdAt }
    pings: [] // last 10 pings: { id, fromId, note, createdAt }
  };
}

let db = defaultDB();
if (fs.existsSync(DB_PATH)) {
  try {
    db = Object.assign(defaultDB(), JSON.parse(fs.readFileSync(DB_PATH, 'utf8')));
  } catch (err) {
    console.error('Failed to read DB, starting fresh backup:', err.message);
    fs.copyFileSync(DB_PATH, DB_PATH + '.bak');
    db = defaultDB();
  }
}

let saveTimer = null;
function saveDB(immediate = false) {
  const flush = () => {
    const tmp = DB_PATH + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(db, null, 2), 'utf8');
    fs.renameSync(tmp, DB_PATH);
  };
  if (immediate) {
    if (saveTimer) { clearTimeout(saveTimer); saveTimer = null; }
    flush();
    return;
  }
  if (!saveTimer) {
    saveTimer = setTimeout(() => {
      saveTimer = null;
      try { flush(); } catch (err) { console.error('DB flush error:', err); }
    }, 60);
  }
}

// ================================================================
// Crypto & Security Helpers
// ================================================================
function hashSecret(secret, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(String(secret), salt, 32).toString('hex');
  return { hash, salt };
}

function verifySecret(secret, expectedHash, salt) {
  if (!expectedHash || !salt) return false;
  const candidate = crypto.scryptSync(String(secret), salt, 32);
  const expected = Buffer.from(expectedHash, 'hex');
  if (candidate.length !== expected.length) return false;
  return crypto.timingSafeEqual(candidate, expected);
}

function safeEqualStr(a, b) {
  const ab = Buffer.from(String(a || ''), 'utf8');
  const bb = Buffer.from(String(b || ''), 'utf8');
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

function makeRoomCode() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let out = '';
  for (let i = 0; i < 6; i++) out += chars[crypto.randomInt(chars.length)];
  return out;
}

function makeId(prefix = 'id') {
  return `${prefix}_${Date.now().toString(36)}_${crypto.randomBytes(4).toString('hex')}`;
}

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}

function getToken(req, urlObj) {
  const auth = req.headers.authorization;
  if (auth && auth.startsWith('Bearer ')) return auth.slice(7).trim();
  const cookies = parseCookies(req.headers.cookie);
  if (cookies.bainana_token) return cookies.bainana_token;
  if (urlObj && urlObj.searchParams.get('t')) return urlObj.searchParams.get('t');
  return null;
}

function getMemberFromReq(req, urlObj) {
  const token = getToken(req, urlObj);
  if (!token) return null;
  return db.members.find((m) => safeEqualStr(m.token, token)) || null;
}

function sanitizeMember(m) {
  return {
    id: m.id,
    name: m.name,
    avatar: m.avatar,
    color: m.color,
    moodEmoji: m.moodEmoji || '😊',
    moodText: m.moodText || '',
    moodUpdatedAt: m.moodUpdatedAt || m.createdAt,
    lastSeenAt: m.lastSeenAt || m.createdAt,
    online: activeClients.has(m.id)
  };
}

// Lightweight brute-force rate limiter for auth endpoints
const authAttempts = new Map();
function checkRateLimit(ip) {
  const now = Date.now();
  const entry = authAttempts.get(ip) || { count: 0, resetAt: now + 60_000 };
  if (now > entry.resetAt) {
    entry.count = 0;
    entry.resetAt = now + 60_000;
  }
  entry.count += 1;
  authAttempts.set(ip, entry);
  return entry.count <= 20;
}

// ================================================================
// Real-time Server-Sent Events (SSE) Hub
// ================================================================
const activeClients = new Map(); // memberId -> Set<res>

function addClient(memberId, res) {
  if (!activeClients.has(memberId)) activeClients.set(memberId, new Set());
  activeClients.get(memberId).add(res);
  broadcast('presence', { memberId, online: true, lastSeenAt: Date.now() });
}

function removeClient(memberId, res) {
  const set = activeClients.get(memberId);
  if (set) {
    set.delete(res);
    if (set.size === 0) {
      activeClients.delete(memberId);
      const m = db.members.find((x) => x.id === memberId);
      if (m) {
        m.lastSeenAt = Date.now();
        saveDB();
      }
      broadcast('presence', { memberId, online: false, lastSeenAt: Date.now() });
    }
  }
}

function broadcast(event, payload, excludeMemberId = null) {
  const data = `event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const [memberId, set] of activeClients.entries()) {
    if (excludeMemberId && memberId === excludeMemberId) continue;
    for (const res of set) {
      try { res.write(data); } catch (_) {}
    }
  }
}

// Heartbeat every 25s keeps SSE alive across reverse proxies
setInterval(() => {
  for (const set of activeClients.values()) {
    for (const res of set) {
      try { res.write(': ping\n\n'); } catch (_) {}
    }
  }
}, 25_000);

// ================================================================
// Helpers: HTTP & Image Storage
// ================================================================
function sendJSON(res, code, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(body);
}

function setAuthCookie(token) {
  return { 'Set-Cookie': `bainana_token=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000` };
}

function readJSON(req) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_JSON_BYTES) {
        req.destroy();
        reject(new Error('حجم الطلب كبير جداً'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw ? JSON.parse(raw) : {});
      } catch (_) {
        reject(new Error('صيغة JSON غير صحيحة'));
      }
    });
    req.on('error', reject);
  });
}

function saveDataUrlImage(dataUrl) {
  if (!dataUrl || typeof dataUrl !== 'string') return null;
  const match = dataUrl.match(/^data:(image\/(?:jpeg|png|webp|gif));base64,([A-Za-z0-9+/=]+)$/);
  if (!match) throw new Error('صيغة الصورة غير مدعومة (JPG, PNG, WEBP, GIF فقط)');
  const ext = ALLOWED_MIME[match[1]];
  const buf = Buffer.from(match[2], 'base64');
  if (buf.length > MAX_IMAGE_BYTES) throw new Error('حجم الصورة يجب أن يكون أقل من 6 ميجابايت');
  const filename = `${crypto.randomBytes(12).toString('hex')}.${ext}`;
  fs.writeFileSync(path.join(UPLOAD_DIR, filename), buf);
  return `/api/media/${filename}`;
}

function cleanText(val, maxLen) {
  if (typeof val !== 'string') return '';
  return val.trim().slice(0, maxLen);
}

function getRoomStatePayload(currentMember) {
  return {
    room: {
      code: db.room.code,
      createdAt: db.room.createdAt,
      locked: db.members.length >= 2,
      memberCount: db.members.length
    },
    me: sanitizeMember(currentMember),
    members: db.members.map(sanitizeMember),
    messages: db.messages.slice(-200),
    moments: db.moments.slice(-80).reverse(),
    listItems: db.listItems,
    lastPing: db.pings.length ? db.pings[db.pings.length - 1] : null
  };
}

// ================================================================
// Static Files Serving
// ================================================================
const STATIC_MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/manifest+json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon'
};

function serveStatic(req, res, pathname) {
  let target = pathname === '/' ? '/index.html' : pathname;
  const safePath = path.normalize(path.join(PUBLIC_DIR, target));
  if (!safePath.startsWith(PUBLIC_DIR)) {
    res.writeHead(403); res.end('Forbidden'); return;
  }
  if (!fs.existsSync(safePath) || fs.statSync(safePath).isDirectory()) {
    res.writeHead(404); res.end('Not found'); return;
  }
  const ext = path.extname(safePath);
  res.writeHead(200, { 'Content-Type': STATIC_MIME[ext] || 'application/octet-stream' });
  fs.createReadStream(safePath).pipe(res);
}

// ================================================================
// HTTP Request Router
// ================================================================
const server = http.createServer(async (req, res) => {
  const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = urlObj.pathname;
  const method = req.method;
  const ip = req.socket.remoteAddress || 'unknown';

  try {
    // Public room bootstrap info (never exposes messages, names, or secrets!)
    if (method === 'GET' && pathname === '/api/status') {
      const member = getMemberFromReq(req, urlObj);
      return sendJSON(res, 200, {
        hasRoom: Boolean(db.room),
        locked: db.members.length >= 2,
        memberCount: db.members.length,
        authenticated: Boolean(member)
      });
    }

    // Create the private 2-person room (only allowed when no room exists)
    if (method === 'POST' && pathname === '/api/setup') {
      if (!checkRateLimit(ip)) return sendJSON(res, 429, { error: 'محاولات كثيرة، انتظر دقيقة' });
      if (db.room) return sendJSON(res, 409, { error: 'المساحة مُنشأة بالفعل — استخدم الدخول أو الانضمام' });
      const body = await readJSON(req);
      const name = cleanText(body.name, 28);
      const avatar = cleanText(body.avatar, 8) || '😎';
      const color = /^#[0-9a-fA-F]{6}$/.test(body.color) ? body.color : '#0d9488';
      const passcode = cleanText(body.passcode, 32);
      const pin = cleanText(body.pin, 12);
      const customCode = cleanText(body.roomCode, 10).toUpperCase().replace(/[^A-Z0-9]/g, '');

      if (!name) return sendJSON(res, 400, { error: 'اكتب اسمك أولاً' });
      if (passcode.length < 4) return sendJSON(res, 400, { error: 'كلمة مرور المساحة يجب أن تكون 4 أحرف/أرقام على الأقل' });

      const roomCode = customCode.length >= 4 ? customCode : makeRoomCode();
      const pass = hashSecret(passcode);
      const pinHashed = pin ? hashSecret(pin) : { hash: null, salt: null };
      const token = crypto.randomBytes(24).toString('hex');

      const member = {
        id: makeId('u'),
        name,
        avatar,
        color,
        pinHash: pinHashed.hash,
        pinSalt: pinHashed.salt,
        token,
        moodEmoji: '✨',
        moodText: 'هنا دلوقتي',
        moodUpdatedAt: Date.now(),
        createdAt: Date.now(),
        lastSeenAt: Date.now()
      };

      db.room = { code: roomCode, passcodeHash: pass.hash, passcodeSalt: pass.salt, createdAt: Date.now() };
      db.members = [member];
      saveDB(true);

      return sendJSON(res, 201, { token, ...getRoomStatePayload(member) }, setAuthCookie(token));
    }

    // Join as the 2nd friend (HARD-LOCKED to 2 people max!)
    if (method === 'POST' && pathname === '/api/join') {
      if (!checkRateLimit(ip)) return sendJSON(res, 429, { error: 'محاولات كثيرة، انتظر دقيقة' });
      if (!db.room) return sendJSON(res, 404, { error: 'لا توجد مساحة بعد — أنشئها أولاً' });
      if (db.members.length >= 2) {
        return sendJSON(res, 403, { error: 'هذه المساحة مكتملة ومقفلة لشخصين فقط 🔒' });
      }
      const body = await readJSON(req);
      const name = cleanText(body.name, 28);
      const avatar = cleanText(body.avatar, 8) || '😄';
      const color = /^#[0-9a-fA-F]{6}$/.test(body.color) ? body.color : '#f59e0b';
      const roomCode = cleanText(body.roomCode, 10).toUpperCase();
      const passcode = cleanText(body.passcode, 32);
      const pin = cleanText(body.pin, 12);

      if (!name) return sendJSON(res, 400, { error: 'اكتب اسمك أولاً' });
      if (!safeEqualStr(roomCode, db.room.code) || !verifySecret(passcode, db.room.passcodeHash, db.room.passcodeSalt)) {
        return sendJSON(res, 401, { error: 'رمز الغرفة أو كلمة المرور غير صحيحة' });
      }
      if (db.members.some((m) => m.name.toLowerCase() === name.toLowerCase())) {
        return sendJSON(res, 409, { error: 'هذا الاسم مستخدم بالفعل من قِبل صديقك — اختر اسماً مختلفاً' });
      }

      const pinHashed = pin ? hashSecret(pin) : { hash: null, salt: null };
      const token = crypto.randomBytes(24).toString('hex');
      const member = {
        id: makeId('u'),
        name,
        avatar,
        color,
        pinHash: pinHashed.hash,
        pinSalt: pinHashed.salt,
        token,
        moodEmoji: '👋',
        moodText: 'انضممت للمساحة!',
        moodUpdatedAt: Date.now(),
        createdAt: Date.now(),
        lastSeenAt: Date.now()
      };

      db.members.push(member);
      saveDB(true);

      broadcast('member_joined', { member: sanitizeMember(member), locked: true });
      return sendJSON(res, 201, { token, ...getRoomStatePayload(member) }, setAuthCookie(token));
    }

    // Re-enter your own slot on a new device using room code + passcode + your name + personal PIN
    if (method === 'POST' && pathname === '/api/login') {
      if (!checkRateLimit(ip)) return sendJSON(res, 429, { error: 'محاولات كثيرة، انتظر دقيقة' });
      if (!db.room) return sendJSON(res, 404, { error: 'لا توجد مساحة بعد' });
      const body = await readJSON(req);
      const roomCode = cleanText(body.roomCode, 10).toUpperCase();
      const passcode = cleanText(body.passcode, 32);
      const name = cleanText(body.name, 28);
      const pin = cleanText(body.pin, 12);

      if (!safeEqualStr(roomCode, db.room.code) || !verifySecret(passcode, db.room.passcodeHash, db.room.passcodeSalt)) {
        return sendJSON(res, 401, { error: 'رمز الغرفة أو كلمة المرور غير صحيحة' });
      }
      const member = db.members.find((m) => m.name.toLowerCase() === name.toLowerCase());
      if (!member) return sendJSON(res, 404, { error: 'لم يتم العثور على حساب بهذا الاسم في هذه المساحة' });
      if (member.pinHash && !verifySecret(pin, member.pinHash, member.pinSalt)) {
        return sendJSON(res, 401, { error: 'الرمز الشخصي (PIN) غير صحيح' });
      }
      return sendJSON(res, 200, { token: member.token, ...getRoomStatePayload(member) }, setAuthCookie(member.token));
    }

    if (method === 'POST' && pathname === '/api/logout') {
      return sendJSON(res, 200, { ok: true }, { 'Set-Cookie': 'bainana_token=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0' });
    }

    // ---- Authenticated Endpoints Below ----
    if (pathname.startsWith('/api/')) {
      const me = getMemberFromReq(req, urlObj);
      if (!me) return sendJSON(res, 401, { error: 'يجب تسجيل الدخول أولاً' });

      if (method === 'GET' && pathname === '/api/state') {
        return sendJSON(res, 200, getRoomStatePayload(me));
      }

      // Authenticated private media serving (no public access!)
      if (method === 'GET' && pathname.startsWith('/api/media/')) {
        const file = path.basename(pathname);
        if (!/^[a-f0-9]+\.(jpg|png|webp|gif)$/.test(file)) {
          return sendJSON(res, 400, { error: 'ملف غير صالح' });
        }
        const full = path.join(UPLOAD_DIR, file);
        if (!fs.existsSync(full)) return sendJSON(res, 404, { error: 'الصورة غير موجودة' });
        const ext = path.extname(file).slice(1);
        const mime = ext === 'jpg' ? 'image/jpeg' : `image/${ext}`;
        res.writeHead(200, { 'Content-Type': mime, 'Cache-Control': 'private, max-age=86400' });
        fs.createReadStream(full).pipe(res);
        return;
      }

      // Realtime SSE stream
      if (method === 'GET' && pathname === '/api/events') {
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          'Connection': 'keep-alive',
          'X-Accel-Buffering': 'no'
        });
        res.write(`event: connected\ndata: ${JSON.stringify({ me: me.id })}\n\n`);
        addClient(me.id, res);
        req.on('close', () => removeClient(me.id, res));
        return;
      }

      // Send chat message (text and/or image + optional reply)
      if (method === 'POST' && pathname === '/api/messages') {
        const body = await readJSON(req);
        const text = cleanText(body.text, 2000);
        const image = body.image ? saveDataUrlImage(body.image) : null;
        if (!text && !image) return sendJSON(res, 400, { error: 'الرسالة فارغة' });

        let replyTo = null;
        if (body.replyToId) {
          const orig = db.messages.find((m) => m.id === body.replyToId);
          if (orig) replyTo = { id: orig.id, senderId: orig.senderId, text: (orig.text || '📷 صورة').slice(0, 80) };
        }

        const msg = {
          id: makeId('m'),
          senderId: me.id,
          text,
          image,
          replyTo,
          reactions: {},
          readBy: [me.id],
          createdAt: Date.now()
        };
        db.messages.push(msg);
        if (db.messages.length > 600) db.messages.splice(0, db.messages.length - 600);
        saveDB();
        broadcast('message', msg);
        return sendJSON(res, 201, msg);
      }

      // Typing indicator
      if (method === 'POST' && pathname === '/api/typing') {
        const body = await readJSON(req);
        broadcast('typing', { memberId: me.id, typing: Boolean(body.typing) }, me.id);
        return sendJSON(res, 200, { ok: true });
      }

      // Mark messages as read
      if (method === 'POST' && pathname === '/api/messages/read') {
        let changed = false;
        const readIds = [];
        for (const msg of db.messages.slice(-80)) {
          if (msg.senderId !== me.id && !msg.readBy.includes(me.id)) {
            msg.readBy.push(me.id);
            readIds.push(msg.id);
            changed = true;
          }
        }
        if (changed) {
          saveDB();
          broadcast('read', { readerId: me.id, messageIds: readIds });
        }
        return sendJSON(res, 200, { ok: true, count: readIds.length });
      }

      // Toggle reaction on message
      const reactMatch = pathname.match(/^\/api\/messages\/([^/]+)\/react$/);
      if (method === 'POST' && reactMatch) {
        const msg = db.messages.find((m) => m.id === reactMatch[1]);
        if (!msg) return sendJSON(res, 404, { error: 'الرسالة غير موجودة' });
        const body = await readJSON(req);
        const emoji = String(body.emoji || '');
        if (!ALLOWED_REACTIONS.has(emoji)) return sendJSON(res, 400, { error: 'تفاعل غير مدعوم' });
        if (msg.reactions[me.id] === emoji) delete msg.reactions[me.id];
        else msg.reactions[me.id] = emoji;
        saveDB();
        broadcast('reaction', { messageId: msg.id, reactions: msg.reactions });
        return sendJSON(res, 200, { messageId: msg.id, reactions: msg.reactions });
      }

      // Update live mood/status
      if (method === 'POST' && pathname === '/api/mood') {
        const body = await readJSON(req);
        me.moodEmoji = cleanText(body.emoji, 8) || '😊';
        me.moodText = cleanText(body.text, 60);
        me.moodUpdatedAt = Date.now();
        saveDB();
        const safe = sanitizeMember(me);
        broadcast('mood', safe);
        return sendJSON(res, 200, safe);
      }

      // Send playful Ping / نغزة to friend
      if (method === 'POST' && pathname === '/api/ping') {
        const body = await readJSON(req);
        const ping = {
          id: makeId('p'),
          fromId: me.id,
          note: cleanText(body.note, 60) || 'نغزة!',
          createdAt: Date.now()
        };
        db.pings.push(ping);
        if (db.pings.length > 10) db.pings.shift();
        saveDB();
        broadcast('ping', ping);
        return sendJSON(res, 201, ping);
      }

      // Create shared Moment (private feed post)
      if (method === 'POST' && pathname === '/api/moments') {
        const body = await readJSON(req);
        const caption = cleanText(body.caption, 400);
        const image = body.image ? saveDataUrlImage(body.image) : null;
        if (!caption && !image) return sendJSON(res, 400, { error: 'أضف صورة أو تعليقاً' });
        const moment = {
          id: makeId('mom'),
          authorId: me.id,
          image,
          caption,
          likes: [],
          comments: [],
          createdAt: Date.now()
        };
        db.moments.push(moment);
        saveDB();
        broadcast('moment', moment);
        return sendJSON(res, 201, moment);
      }

      // Like/unlike moment
      const likeMatch = pathname.match(/^\/api\/moments\/([^/]+)\/like$/);
      if (method === 'POST' && likeMatch) {
        const mom = db.moments.find((x) => x.id === likeMatch[1]);
        if (!mom) return sendJSON(res, 404, { error: 'اللحظة غير موجودة' });
        const idx = mom.likes.indexOf(me.id);
        if (idx === -1) mom.likes.push(me.id);
        else mom.likes.splice(idx, 1);
        saveDB();
        broadcast('moment_update', mom);
        return sendJSON(res, 200, mom);
      }

      // Comment on moment
      const commentMatch = pathname.match(/^\/api\/moments\/([^/]+)\/comment$/);
      if (method === 'POST' && commentMatch) {
        const mom = db.moments.find((x) => x.id === commentMatch[1]);
        if (!mom) return sendJSON(res, 404, { error: 'اللحظة غير موجودة' });
        const body = await readJSON(req);
        const text = cleanText(body.text, 300);
        if (!text) return sendJSON(res, 400, { error: 'التعليق فارغ' });
        mom.comments.push({ id: makeId('c'), authorId: me.id, text, createdAt: Date.now() });
        saveDB();
        broadcast('moment_update', mom);
        return sendJSON(res, 201, mom);
      }

      // Shared List (movies, games, trips, notes)
      if (method === 'POST' && pathname === '/api/list') {
        const body = await readJSON(req);
        const text = cleanText(body.text, 140);
        const category = ['فيلم', 'لعبة', 'مشوار', 'ملاحظة'].includes(body.category) ? body.category : 'ملاحظة';
        if (!text) return sendJSON(res, 400, { error: 'اكتب شيئاً لإضافته' });
        const item = { id: makeId('li'), text, category, done: false, createdBy: me.id, createdAt: Date.now() };
        db.listItems.unshift(item);
        saveDB();
        broadcast('list_update', db.listItems);
        return sendJSON(res, 201, item);
      }

      const listMatch = pathname.match(/^\/api\/list\/([^/]+)$/);
      if (method === 'PATCH' && listMatch) {
        const item = db.listItems.find((x) => x.id === listMatch[1]);
        if (!item) return sendJSON(res, 404, { error: 'العنصر غير موجود' });
        const body = await readJSON(req);
        if (typeof body.done === 'boolean') item.done = body.done;
        if (typeof body.text === 'string' && body.text.trim()) item.text = cleanText(body.text, 140);
        saveDB();
        broadcast('list_update', db.listItems);
        return sendJSON(res, 200, item);
      }

      if (method === 'DELETE' && listMatch) {
        const idx = db.listItems.findIndex((x) => x.id === listMatch[1]);
        if (idx === -1) return sendJSON(res, 404, { error: 'العنصر غير موجود' });
        db.listItems.splice(idx, 1);
        saveDB();
        broadcast('list_update', db.listItems);
        return sendJSON(res, 200, { ok: true });
      }

      return sendJSON(res, 404, { error: 'المسار غير موجود' });
    }

    // Serve PWA static frontend
    serveStatic(req, res, pathname);
  } catch (err) {
    console.error('Server error:', err);
    if (!res.headersSent) {
      sendJSON(res, 400, { error: err.message || 'حدث خطأ غير متوقع' });
    }
  }
});

server.listen(PORT, HOST, () => {
  console.log(`\n✨ بَينَنا (Bainana) يعمل الآن على: http://localhost:${PORT}`);
  console.log(`🔒 قفل الخصوصية مفعّل: شخصين كحد أقصى فقط.\n`);
});

const shutdown = () => {
  try { saveDB(true); } catch (_) {}
  server.close(() => process.exit(0));
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
