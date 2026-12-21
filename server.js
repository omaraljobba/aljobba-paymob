'use strict';
/* Aljobba Play - the smallest Paymob endpoint.
   POST /orders        { pack, player }  -> { orderId, checkoutUrl }
   POST /paymob/callback                 <- Paymob webhook (HMAC verified)
   GET  /orders/:id                      -> { status, pack, coins }
   GET  /paymob/redirect                 <- where Paymob sends the player back
   Nothing here trusts the client: a coin credit is only ever read back through
   GET /orders/:id, and only after a callback that passes the HMAC check. */
const http = require('http');
const crypto = require('crypto');
const fs = require('fs');

const MODE = process.env.PAYMOB_MODE || 'test';            // 'test' | 'live' - a config change only
const BASE = process.env.PAYMOB_BASE || 'https://accept.paymob.com/api';
const API_KEY = process.env.PAYMOB_API_KEY || '';
const INTEGRATION_ID = process.env.PAYMOB_INTEGRATION_ID || '';   // different number in live mode
const IFRAME_ID = process.env.PAYMOB_IFRAME_ID || '';             // optional, if he uses an iframe
const HMAC_SECRET = process.env.PAYMOB_HMAC || '';               // live mode has its own
const CURRENCY = process.env.PAYMOB_CURRENCY || 'EGP';
const PORT = Number(process.env.PORT || 8790);
const STORE = process.env.ORDERS_FILE || '/tmp/aljobba-orders.json';
const PUBLIC_URL = (function () {
  /* a bare host in the env var must not turn the redirect into a path on this service */
  let u = String(process.env.PUBLIC_URL || ('http://127.0.0.1:' + PORT)).trim();
  if (!/^https?:\/\//i.test(u)) u = 'https://' + u;
  return u.replace(/\/+$/, '');
})();

/* the four packs, in piastres, exactly as the game shows them */
const PACKS = {
  p300:  { coins: 300,  amount: 2500 },
  p1000: { coins: 1000, amount: 7000 },
  p2500: { coins: 2500, amount: 15000 },
  p6000: { coins: 6000, amount: 32500 }
};

function load() { try { return JSON.parse(fs.readFileSync(STORE, 'utf8')); } catch (e) { return {}; } }
function save(db) { fs.writeFileSync(STORE, JSON.stringify(db, null, 1)); }
function id() { return crypto.randomBytes(8).toString('hex'); }

async function paymob(path, body) {
  const res = await fetch(BASE + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  const text = await res.text();
  let data = null;
  try { data = JSON.parse(text); } catch (e) { data = { raw: text }; }
  if (!res.ok) throw new Error('paymob ' + path + ' ' + res.status + ' ' + text.slice(0, 200));
  return data;
}

/* Paymob's documented HMAC order for a transaction callback */
const HMAC_FIELDS = [
  'amount_cents', 'created_at', 'currency', 'error_occured', 'has_parent_transaction',
  'id', 'integration_id', 'is_3d_secure', 'is_auth', 'is_capture', 'is_refunded',
  'is_standalone_payment', 'is_voided', 'order.id', 'owner', 'pending',
  'source_data.pan', 'source_data.sub_type', 'source_data.type', 'success'
];
function pick(obj, dotted) {
  return dotted.split('.').reduce(function (o, k) { return (o == null ? undefined : o[k]); }, obj);
}
function hmacOf(obj) {
  const joined = HMAC_FIELDS.map(function (f) {
    const v = pick(obj, f);
    return v === undefined || v === null ? '' : String(v);
  }).join('');
  return crypto.createHmac('sha512', HMAC_SECRET).update(joined).digest('hex');
}
function hmacOk(obj, given) {
  if (!given || !HMAC_SECRET) return false;
  const want = hmacOf(obj);
  const a = Buffer.from(String(given).toLowerCase()), b = Buffer.from(want);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

async function createOrder(packId, player) {
  const pack = PACKS[packId];
  if (!pack) throw Object.assign(new Error('unknown pack'), { code: 400 });
  const auth = await paymob('/auth/tokens', { api_key: API_KEY });
  const order = await paymob('/ecommerce/orders', {
    auth_token: auth.token,
    delivery_needed: false,
    amount_cents: pack.amount,
    currency: CURRENCY,
    merchant_order_id: id(),
    items: [{ name: 'Aljobba coins ' + pack.coins, amount_cents: pack.amount, quantity: 1 }]
  });
  const key = await paymob('/acceptance/payment_keys', {
    auth_token: auth.token,
    amount_cents: pack.amount,
    expiration: 3600,
    order_id: order.id,
    currency: CURRENCY,
    integration_id: Number(INTEGRATION_ID),
    billing_data: {
      first_name: 'Aljobba', last_name: 'Player', email: 'player@aljobba.app',
      phone_number: 'NA', street: 'NA', building: 'NA', floor: 'NA', apartment: 'NA',
      city: 'NA', state: 'NA', country: 'EG', postal_code: 'NA', shipping_method: 'NA'
    }
  });
  const db = load();
  const localId = id();
  db[localId] = { id: localId, pack: packId, coins: pack.coins, amount: pack.amount, player: player || '', paymobOrder: order.id, status: 'pending', mode: MODE, created: Date.now() };
  save(db);
  const checkoutUrl = IFRAME_ID
    ? BASE + '/acceptance/iframes/' + IFRAME_ID + '?payment_token=' + key.token
    : BASE + '/acceptance/payments/pay?payment_token=' + key.token;
  return { orderId: localId, paymobOrder: order.id, checkoutUrl: checkoutUrl, amount: pack.amount, coins: pack.coins, mode: MODE };
}

function settle(payload, res) {
  const db = load();
  const orderId = payload && payload.order && payload.order.id;
  const entry = Object.keys(db).map(function (k) { return db[k]; }).find(function (o) { return String(o.paymobOrder) === String(orderId); });
  if (!entry) return res(404, { ok: false, reason: 'unknown order' });
  if (!hmacOk(payload, payload.hmac)) return res(401, { ok: false, reason: 'bad hmac' });
  const paid = payload.success === true || payload.success === 'true';
  if (!paid) { entry.status = 'failed'; save(db); return res(200, { ok: true, status: 'failed' }); }
  if (Number(payload.amount_cents) !== entry.amount) { entry.status = 'failed'; save(db); return res(400, { ok: false, reason: 'amount mismatch' }); }
  entry.status = 'paid';
  entry.transaction = payload.id;
  entry.paidAt = Date.now();
  save(db);
  return res(200, { ok: true, status: 'paid' });
}

/* Ask Paymob itself what happened to an order. The callback can miss (the free
   Render plan sleeps, and Paymob retries a URL that is cold), so a pending
   order is checked against Paymob's own transaction list before it is trusted. */
async function verify(entry) {
  if (!entry || entry.status !== 'pending' || !entry.paymobOrder) return entry;
  try {
    const auth = await paymob('/auth/tokens', { api_key: API_KEY });
    const r = await fetch(BASE + '/acceptance/transactions?order_id=' + encodeURIComponent(entry.paymobOrder), {
      headers: { Authorization: 'Bearer ' + auth.token }
    });
    if (!r.ok) return entry;
    const list = await r.json();
    const arr = Array.isArray(list) ? list : (list && list.results) || [];
    const tx = arr.find(function (t) { return t && t.order && String(t.order.id) === String(entry.paymobOrder); }) || arr[0];
    if (!tx) return entry;
    const db = load();
    const fresh = db[entry.id] || entry;
    const ok = tx.success === true || tx.success === 'true';
    const pending = tx.pending === true || tx.pending === 'true';
    if (ok) {
      if (Number(tx.amount_cents) !== fresh.amount) { fresh.status = 'failed'; fresh.note = 'amount mismatch'; }
      else { fresh.status = 'paid'; fresh.transaction = tx.id; fresh.paidAt = Date.now(); }
    } else if (!pending) {
      fresh.status = 'failed'; fresh.note = 'declined';
    }
    db[fresh.id] = fresh;
    save(db);
    return fresh;
  } catch (e) { return entry; }
}

/* TEMPORARY probe: ask Paymob what a given integration ID accepts. Removed right after use. */
async function probeIntegration(id) {
  const out = { integration_id: id };
  try {
    const auth = await paymob('/auth/tokens', { api_key: API_KEY });
    const order = await paymob('/ecommerce/orders', {
      auth_token: auth.token, delivery_needed: false, amount_cents: 2500,
      currency: CURRENCY, merchant_order_id: 'probe-' + id + '-' + Date.now(),
      items: [{ name: 'probe', amount_cents: 2500, quantity: 1 }]
    });
    try {
      const key = await paymob('/acceptance/payment_keys', {
        auth_token: auth.token, amount_cents: 2500, expiration: 300,
        order_id: order.id, currency: CURRENCY, integration_id: Number(id),
        billing_data: {
          first_name: 'Probe', last_name: 'Test', email: 'probe@aljobba.app',
          phone_number: 'NA', street: 'NA', building: 'NA', floor: 'NA', apartment: 'NA',
          city: 'NA', state: 'NA', country: 'EG', postal_code: 'NA', shipping_method: 'NA'
        }
      });
      out.ok = true;
      out.token_prefix = String(key.token || '').slice(0, 20);
    } catch (e) {
      out.ok = false;
      out.error = String((e && e.message) || e).slice(0, 400);
    }
  } catch (e) {
    out.ok = false;
    out.error = 'auth/order: ' + String((e && e.message) || e).slice(0, 300);
  }
  return out;
}

/* TEMPORARY: try a wallet pay call with one integration ID. Removed after use. */
async function probeWallet(id, msisdn, subtype) {
  const out = { integration_id: id, subtype: subtype || 'WALLET', msisdn: String(msisdn || '').replace(/\d(?=\d{3})/g, '*') };
  try {
    const auth = await paymob('/auth/tokens', { api_key: API_KEY });
    const order = await paymob('/ecommerce/orders', {
      auth_token: auth.token, delivery_needed: false, amount_cents: 2500,
      currency: CURRENCY, merchant_order_id: 'probe-w-' + id + '-' + Date.now(),
      items: [{ name: 'probe', amount_cents: 2500, quantity: 1 }]
    });
    const key = await paymob('/acceptance/payment_keys', {
      auth_token: auth.token, amount_cents: 2500, expiration: 300,
      order_id: order.id, currency: CURRENCY, integration_id: Number(id),
      billing_data: {
        first_name: 'Probe', last_name: 'Test', email: 'probe@aljobba.app',
        phone_number: 'NA', street: 'NA', building: 'NA', floor: 'NA', apartment: 'NA',
        city: 'NA', state: 'NA', country: 'EG', postal_code: 'NA', shipping_method: 'NA'
      }
    });
    out.key_ok = true;
    const r = await fetch(BASE + '/acceptance/payments/pay', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ source: { identifier: String(msisdn), subtype: subtype || 'WALLET' }, payment_token: key.token })
    });
    const text = await r.text();
    out.pay_status = r.status;
    out.pay_body = text.slice(0, 500);
  } catch (e) {
    out.error = String((e && e.message) || e).slice(0, 400);
  }
  return out;
}

function send(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'Content-Type' });
  res.end(body);
}


/* ---------- المساعد: the in-game assistant, served from here so it does not
   depend on a Cloudflare deploy. Groq answers first because it is fast and
   steady; Gemini is the second line, and its thinking budget is only ever sent
   to gemini* models (sending it to a Gemma model is a 400 that wastes a turn). */
const AI_FACTS = [
  'اسم اللعبة «الجبة» (Aljobba Play): لعبة عربيات ثلاثية الأبعاد بتشتغل في المتصفح، فيها عالم مفتوح وسباقات.',
  'العربيات وأسعارها بالعملات الذهبية: بيك أب مجانية؛ جولف ١٥٠؛ هاتشباك ١٨٠؛ كي فان ٢٠٠؛ سيدان ٢٢٠؛ ستيشن ٢٤٠؛ سوبر كار ٢٥٠٠؛ ميني فان ٢٨٠؛ تاكسي ٢٦٠؛ تاكسي اصفر ٢٦٠؛ فان توصيل ٣٢٠؛ فان كبير ٤٠٠؛ SUV ٤٢٠؛ دون باجي ٥٢٠؛ 4x4 ٥٢٠؛ كلاسيك كوبيه ٥٥٠؛ ماسل كار ٦٠٠؛ رالي ٧٠٠؛ مدرعة ٩٠٠؛ بوليس ١٠٠٠؛ عربية طايرة ١٦٠٠؛ فورمولا ١٨٠٠.',
  'الشخصيات: زياد وزينب مجانًا من أول ما تبدأ، وأي شخصية تانية من متجر الشخصيات بـ٣٠٠ عملة.',
  'العملات الذهبية: بتتكسب من السباقات، و٥ عملات كل يوم لما تنشر حالة في الدردشة.',
  'شحن العملات (لسه مش متوصل بالدفع، الأسعار مبدئية): ٣٠٠ عملة بـ٢٥ جنيه، ١٠٠٠ بـ٧٠، ٢٥٠٠ بـ١٥٠، ٦٠٠٠ بـ٣٢٥ جنيه مصري.',
  'السباقات: ٩ عوالم (الساحل، الصحراء، المستقبل، المدينة، الجبال، الغابات، الفضاء، عصر الديناصورات، الشاطئ) و٥ أنواع (واقعي، شوارع، دريفت، خيالي، قفزات).',
  'التحكم في السباق: عصا، دركسون، أزرار، لمس الجانبين، تيلت، أو تلقائي.',
  'تطبيقات الهاتف جوه اللعبة: الدردشة، المتجر، الإعدادات، الكاميرا، المعرض، شحن العملات، والمساعد.',
  'الحالات في الدردشة بتفضل ظاهرة ٢٤ ساعة، وليها عدّاد مشاهدات.',
  'الكاميرا بتصوّر بالكاميرا الأمامية أو الخلفية أو تصوير الشاشة، والمعرض فيه مشاركة وتعديل وحذف.'
].join('\n');
const AI_SYSTEM = 'انت «المساعد»، مساعد ذكي جوه لعبة «الجبة». ردّك دايمًا بالمصري، قصير وودود، من غير حشو. ' +
  'جاوب على أسئلة اللعبة من الحقائق اللي تحت بس، ولو حاجة مش موجودة فيها قول بصراحة إنك مش متأكد ومتخترعش. ' +
  'وتقدر تجاوب على أسئلة عامة كمان لو حد سأل. متقولش أبدًا إنك موديل أو شركة.\n\nحقائق اللعبة:\n' + AI_FACTS;

const GEMINI_KEY = process.env.GEMINI_API_KEY || '';
const GROQ_KEY = process.env.GROQ_API_KEY || '';
const splitList = function (v, d) { return String(v || d).split(',').map(function (x) { return x.trim(); }).filter(Boolean); };
const GROQ_MODELS = splitList(process.env.AI_GROQ_MODELS, 'openai/gpt-oss-120b,openai/gpt-oss-20b');
const GEMINI_MODELS = splitList(process.env.AI_GEMINI_MODELS, 'gemini-flash-latest,gemini-3.5-flash,gemma-4-26b-a4b-it');

const aiHits = new Map();
function aiBump(key, limit) {
  const day = new Date().toISOString().slice(0, 10), k = key + ':' + day;
  const n = (aiHits.get(k) || 0) + 1;
  if (n > limit) return { ok: false, limit: limit };
  aiHits.set(k, n);
  if (aiHits.size > 4000) aiHits.clear();
  return { ok: true, limit: limit };
}
function aiClean(msgs) {
  const out = [];
  (Array.isArray(msgs) ? msgs : []).slice(-12).forEach(function (m) {
    const text = String((m && m.text) || '').slice(0, 2000).trim();
    if (!text) return;
    out.push({ role: (m.role === 'model' || m.role === 'assistant') ? 'model' : 'user', text: text });
  });
  return out;
}
async function fetchJson(url, opts, budget) {
  const ctl = new AbortController();
  const to = setTimeout(function () { ctl.abort(); }, budget);
  try {
    const r = await fetch(url, Object.assign({}, opts, { signal: ctl.signal }));
    const text = await r.text();
    if (!r.ok) { const e = new Error('http ' + r.status + ' ' + text.slice(0, 140)); e.status = r.status; e.body = text; throw e; }
    return JSON.parse(text);
  } finally { clearTimeout(to); }
}
async function groqOnce(model, msgs) {
  const messages = [{ role: 'system', content: AI_SYSTEM }].concat(msgs.map(function (m) {
    return { role: m.role === 'model' ? 'assistant' : 'user', content: m.text };
  }));
  const data = await fetchJson('https://api.groq.com/openai/v1/chat/completions', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + GROQ_KEY },
    body: JSON.stringify({ model: model, messages: messages, temperature: 0.7, max_tokens: 500 })
  }, 14000);
  const reply = (((data.choices || [])[0] || {}).message || {}).content || '';
  if (!reply.trim()) throw new Error('groq ' + model + ' empty reply');
  return reply.trim();
}
async function geminiOnce(model, msgs) {
  const contents = [{ role: 'user', parts: [{ text: AI_SYSTEM }] }, { role: 'model', parts: [{ text: 'تمام، جاهز.' }] }];
  msgs.forEach(function (m) { contents.push({ role: m.role, parts: [{ text: m.text }] }); });
  const gen = { temperature: 0.7, maxOutputTokens: 500, topP: 0.95 };
  if (/^gemini/i.test(model)) gen.thinkingConfig = { thinkingBudget: 0 };
  const data = await fetchJson('https://generativelanguage.googleapis.com/v1beta/models/' + model + ':generateContent?key=' + encodeURIComponent(GEMINI_KEY), {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ contents: contents, generationConfig: gen })
  }, 16000);
  const parts = (((data.candidates || [])[0] || {}).content || {}).parts || [];
  const reply = parts.filter(function (p) { return p && !p.thought && p.text; }).map(function (p) { return p.text; }).join('').trim();
  if (!reply) throw new Error('gemini ' + model + ' empty reply');
  return reply;
}
async function aiReply(body) {
  const device = String((body && body.device) || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 40) || 'anon';
  const force = String((body && body.force) || '');
  const msgs = aiClean(body && body.messages);
  if (!msgs.length) return { code: 400, obj: { ok: false, reason: 'empty' } };
  const perDevice = aiBump('ai:d:' + device, 30);
  if (!perDevice.ok) return { code: 429, obj: { ok: false, reason: 'device_limit', reply: 'وصلت لحد رسايل المساعد النهارده. جرّب تاني بكرة.' } };
  const global = aiBump('ai:g', 800);
  if (!global.ok) return { code: 429, obj: { ok: false, reason: 'global_limit', reply: 'المساعد مشغول جدًا النهارده. جرّب تاني بكرة.' } };
  const errors = [];
  const wantGroq = force !== 'gemini';
  const wantGemini = force !== 'groq';
  if (wantGroq) {
    if (!GROQ_KEY) errors.push('groq key missing');
    else for (let i = 0; i < GROQ_MODELS.length; i++) {
      try { return { code: 200, obj: { ok: true, reply: await groqOnce(GROQ_MODELS[i], msgs), provider: 'groq', model: GROQ_MODELS[i] } }; }
      catch (e) { errors.push('groq ' + GROQ_MODELS[i] + ' ' + String(e && e.message)); }
    }
  }
  if (wantGemini) {
    if (!GEMINI_KEY) errors.push('gemini key missing');
    else for (let i = 0; i < GEMINI_MODELS.length; i++) {
      try { return { code: 200, obj: { ok: true, reply: await geminiOnce(GEMINI_MODELS[i], msgs), provider: 'gemini', model: GEMINI_MODELS[i] } }; }
      catch (e) { errors.push('gemini ' + GEMINI_MODELS[i] + ' ' + String(e && e.message)); }
    }
  }
  return { code: 503, obj: { ok: false, reason: 'ai_unavailable', reply: 'المساعد مش متاح دلوقتي. جرّب بعد شوية.', errors: errors.slice(0, 8) } };
}


/* ---------- اللاعبون: real player identities, the leaderboard, friend requests
   and the play-together invite. Stored in a small JSON file next to the orders;
   Render's free filesystem is ephemeral, so a redeploy resets it - the board says
   how many players it knows rather than inventing any. */
const SOCIAL_STORE = process.env.SOCIAL_FILE || '/tmp/aljobba-social.json';
const ONLINE_MS = 90 * 1000;            /* a heartbeat older than this is offline */
const KEEP_MS = 30 * 24 * 3600 * 1000;  /* forget players unseen for a month */

function socialLoad() {
  try {
    const db = JSON.parse(fs.readFileSync(SOCIAL_STORE, 'utf8'));
    if (!db || typeof db !== 'object') return { players: {}, friends: {}, requests: {}, invites: {} };
    db.players = db.players || {}; db.friends = db.friends || {};
    db.requests = db.requests || {}; db.invites = db.invites || {};
    return db;
  } catch (e) { return { players: {}, friends: {}, requests: {}, invites: {} }; }
}
function socialSave(db) {
  try { fs.writeFileSync(SOCIAL_STORE, JSON.stringify(db)); } catch (e) {}
}
function cleanId(v) { return String(v || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 40); }
function cleanName(v) { return String(v || '').replace(/[\u0000-\u001f<>]/g, '').trim().slice(0, 24); }
function pairKey(a, b) { return [a, b].sort().join('|'); }

function playerRow(p, me, now, db) {
  const fk = pairKey(me, p.id);
  const req = db.requests[fk];
  return {
    id: p.id, name: p.name, firstSeen: p.firstSeen, lastSeen: p.lastSeen,
    online: (now - p.lastSeen) < ONLINE_MS,
    friend: !!db.friends[fk],
    pending: req ? (req.to === me ? 'in' : 'out') : '',
    invite: (db.invites[fk] && (now - db.invites[fk].at) < 5 * 60 * 1000) ? (db.invites[fk].to === me ? 'in' : 'out') : '',
    inviteState: db.invites[fk] ? db.invites[fk].state : ''
  };
}
function board(body) {
  const db = socialLoad(), now = Date.now();
  const me = cleanId(body && body.me);
  Object.keys(db.players).forEach(function (k) {
    if (now - db.players[k].lastSeen > KEEP_MS) delete db.players[k];
  });
  const rows = Object.keys(db.players).map(function (k) { return playerRow(db.players[k], me, now, db); });
  const order = String((body && body.order) || 'join');
  rows.sort(function (a, b) {
    if (order === 'online') {
      if (a.online !== b.online) return a.online ? -1 : 1;
      return b.lastSeen - a.lastSeen;
    }
    if (order === 'name') return String(a.name).localeCompare(String(b.name), 'ar');
    return a.firstSeen - b.firstSeen;
  });
  return { code: 200, obj: { ok: true, now: now, me: me, count: rows.length, online: rows.filter(function (r) { return r.online; }).length, players: rows } };
}
function heartbeat(body) {
  const id = cleanId(body && body.id), name = cleanName(body && body.name);
  if (!id) return { code: 400, obj: { ok: false, reason: 'no id' } };
  const db = socialLoad(), now = Date.now();
  const p = db.players[id];
  if (!p) db.players[id] = { id: id, name: name || ('لاعب ' + id.slice(-4)), firstSeen: now, lastSeen: now };
  else { p.lastSeen = now; if (name) p.name = name; }
  socialSave(db);
  return { code: 200, obj: { ok: true, id: id, name: db.players[id].name, firstSeen: db.players[id].firstSeen, players: Object.keys(db.players).length } };
}
function friendAction(body) {
  const me = cleanId(body && body.me), other = cleanId(body && body.to);
  const action = String((body && body.action) || 'request');
  if (!me || !other || me === other) return { code: 400, obj: { ok: false, reason: 'bad pair' } };
  const db = socialLoad(), now = Date.now(), fk = pairKey(me, other);
  if (!db.players[me] || !db.players[other]) return { code: 404, obj: { ok: false, reason: 'unknown player' } };
  if (action === 'request') {
    if (db.friends[fk]) return { code: 200, obj: { ok: true, state: 'friends' } };
    const cur = db.requests[fk];
    if (cur && cur.to === other) return { code: 200, obj: { ok: true, state: 'pending_out' } };
    if (cur && cur.to === me) {           /* both asked at once: that is a yes */
      db.friends[fk] = { since: now }; delete db.requests[fk]; socialSave(db);
      return { code: 200, obj: { ok: true, state: 'friends' } };
    }
    db.requests[fk] = { from: me, to: other, at: now };
    socialSave(db);
    return { code: 200, obj: { ok: true, state: 'pending_out' } };
  }
  if (action === 'accept' || action === 'decline') {
    const cur = db.requests[fk];
    if (!cur || cur.to !== me) return { code: 409, obj: { ok: false, reason: 'no request to answer' } };
    delete db.requests[fk];
    if (action === 'accept') db.friends[fk] = { since: now };
    socialSave(db);
    return { code: 200, obj: { ok: true, state: action === 'accept' ? 'friends' : 'declined' } };
  }
  if (action === 'remove') { delete db.friends[fk]; socialSave(db); return { code: 200, obj: { ok: true, state: 'none' } }; }
  return { code: 400, obj: { ok: false, reason: 'unknown action' } };
}
function scoreSave(body) {
  const id = cleanId(body && body.id), game = cleanId(body && body.game);
  const v = Math.round(Number(body && body.score));
  const lower = !!(body && body.lower);
  if (!id || !game || !isFinite(v) || v < 0) return { code: 400, obj: { ok: false, reason: 'bad score' } };
  const db = socialLoad();
  if (!db.players[id]) return { code: 404, obj: { ok: false, reason: 'unknown player' } };
  db.scores = db.scores || {};
  db.scores[id] = db.scores[id] || {};
  const cur = db.scores[id][game];
  const better = !cur || (lower ? v < cur.v : v > cur.v);
  if (better) db.scores[id][game] = { v: v, lower: lower, at: Date.now() };
  socialSave(db);
  return { code: 200, obj: { ok: true, game: game, best: db.scores[id][game].v, improved: !!better } };
}
function compare(body) {
  const me = cleanId(body && body.me), other = cleanId(body && body.other);
  if (!me || !other) return { code: 400, obj: { ok: false, reason: 'bad pair' } };
  const db = socialLoad(), now = Date.now();
  if (!db.friends[pairKey(me, other)]) return { code: 403, obj: { ok: false, reason: 'not friends yet' } };
  const mine = (db.scores && db.scores[me]) || {}, theirs = (db.scores && db.scores[other]) || {};
  const games = Object.keys(mine).concat(Object.keys(theirs)).filter(function (g, i, a) { return a.indexOf(g) === i; });
  const rows = games.map(function (g) {
    const a = mine[g] ? mine[g].v : null, b = theirs[g] ? theirs[g].v : null;
    const lower = !!(mine[g] ? mine[g].lower : (theirs[g] ? theirs[g].lower : false));
    let win = 'tie';
    if (a === null && b !== null) win = 'other';
    else if (b === null && a !== null) win = 'me';
    else if (a !== null && b !== null) {
      if (a === b) win = 'tie';
      else win = (lower ? (a < b) : (a > b)) ? 'me' : 'other';
    } else win = 'none';
    return { game: g, mine: a, theirs: b, lower: lower, win: win };
  });
  rows.sort(function (x, y) { return x.game < y.game ? -1 : 1; });
  const meWins = rows.filter(function (r) { return r.win === 'me'; }).length;
  const otherWins = rows.filter(function (r) { return r.win === 'other'; }).length;
  const p1 = db.players[me], p2 = db.players[other];
  return { code: 200, obj: {
    ok: true, me: { id: me, name: p1 ? p1.name : me }, other: { id: other, name: p2 ? p2.name : other },
    rows: rows, meWins: meWins, otherWins: otherWins, played: rows.filter(function (r) { return r.mine !== null || r.theirs !== null; }).length,
    verdict: meWins === otherWins ? 'tie' : (meWins > otherWins ? 'me' : 'other'), now: now } };
}
function playAction(body) {
  const me = cleanId(body && body.me), other = cleanId(body && body.to);
  const action = String((body && body.action) || 'invite');
  if (!me || !other || me === other) return { code: 400, obj: { ok: false, reason: 'bad pair' } };
  const db = socialLoad(), now = Date.now(), fk = pairKey(me, other);
  if (!db.friends[fk]) return { code: 403, obj: { ok: false, reason: 'not friends yet' } };
  if (!db.players[other]) return { code: 404, obj: { ok: false, reason: 'unknown player' } };
  if (action === 'invite') {
    db.invites[fk] = { from: me, to: other, at: now, state: 'pending' };
    socialSave(db);
    return { code: 200, obj: { ok: true, state: 'pending' } };
  }
  if (action === 'accept' || action === 'decline') {
    const cur = db.invites[fk];
    if (!cur || cur.to !== me) return { code: 409, obj: { ok: false, reason: 'no invite to answer' } };
    cur.state = action === 'accept' ? 'accepted' : 'declined';
    cur.at = now;
    socialSave(db);
    return { code: 200, obj: { ok: true, state: cur.state } };
  }
  if (action === 'state') {
    const cur = db.invites[fk];
    return { code: 200, obj: { ok: true, state: cur ? cur.state : 'none', from: cur ? cur.from : '' } };
  }
  return { code: 400, obj: { ok: false, reason: 'unknown action' } };
}

http.createServer(function (req, res) {
  let raw = '';
  req.on('data', function (c) { raw += c; });
  req.on('end', async function () {
    if (req.method === 'OPTIONS') return send(res, 204, {});
    try {
      const url = new URL(req.url, 'http://x');
      if (req.method === 'POST' && url.pathname === '/orders') {
        const body = raw ? JSON.parse(raw) : {};
        return send(res, 200, await createOrder(body.pack, body.player));
      }
      if (req.method === 'POST' && url.pathname === '/paymob/callback') {
        const body = raw ? JSON.parse(raw) : {};
        return settle(body, function (code, obj) { send(res, code, obj); });
      }
      if (req.method === 'GET' && url.pathname === '/paymob/redirect') {
        const q = {};
        url.searchParams.forEach(function (v, k) { q[k] = v; });
        const payload = {
          amount_cents: q.amount_cents, created_at: q.created_at, currency: q.currency,
          error_occured: q.error_occured, has_parent_transaction: q.has_parent_transaction,
          id: q.id, integration_id: q.integration_id, is_3d_secure: q['is_3d_secure'],
          is_auth: q.is_auth, is_capture: q.is_capture, is_refunded: q.is_refunded,
          is_standalone_payment: q.is_standalone_payment, is_voided: q.is_voided,
          owner: q.owner, pending: q.pending, success: q.success,
          order: { id: q['order'] || q['order.id'] },
          source_data: { pan: q['source_data.pan'], sub_type: q['source_data.sub_type'], type: q['source_data.type'] }
        };
        const db = load();
        const entry = Object.keys(db).map(function (k) { return db[k]; }).find(function (o) { return String(o.paymobOrder) === String(payload.order.id); });
        /* the player goes back to the game, not to this service: GAME_URL is the
           address the game is actually served from */
        const back = String(process.env.GAME_URL || PUBLIC_URL).replace(/\/+$/, '');
        const settled = entry ? await verify(entry) : null;
        const target = settled ? (back + '/?paid=' + settled.id + '&status=' + settled.status) : (back + '/?paid=none');
        res.writeHead(302, { Location: target });
        return res.end();
      }
      const m = url.pathname.match(/^\/orders\/([a-f0-9]+)$/);
      if (req.method === 'GET' && m) {
        const db = load();
        let entry = db[m[1]];
        if (!entry) return send(res, 404, { ok: false, reason: 'unknown order' });
        if (entry.status === 'pending') entry = await verify(entry);
        return send(res, 200, { ok: true, id: entry.id, pack: entry.pack, coins: entry.coins, status: entry.status, mode: entry.mode });
      }
      if (req.method === 'POST' && url.pathname === '/players/heartbeat') {
        const body = raw ? JSON.parse(raw) : {};
        const out = heartbeat(body);
        return send(res, out.code, out.obj);
      }
      if (req.method === 'POST' && url.pathname === '/players') {
        const body = raw ? JSON.parse(raw) : {};
        const out = board(body);
        return send(res, out.code, out.obj);
      }
      if (req.method === 'POST' && url.pathname === '/friends') {
        const body = raw ? JSON.parse(raw) : {};
        const out = friendAction(body);
        return send(res, out.code, out.obj);
      }
      if (req.method === 'POST' && url.pathname === '/play') {
        const body = raw ? JSON.parse(raw) : {};
        const out = playAction(body);
        return send(res, out.code, out.obj);
      }
      if (req.method === 'POST' && url.pathname === '/scores') {
        const body = raw ? JSON.parse(raw) : {};
        const out = scoreSave(body);
        return send(res, out.code, out.obj);
      }
      if (req.method === 'POST' && url.pathname === '/compare') {
        const body = raw ? JSON.parse(raw) : {};
        const out = compare(body);
        return send(res, out.code, out.obj);
      }
      if (req.method === 'POST' && url.pathname === '/ai') {
        const body = raw ? JSON.parse(raw) : {};
        const out = await aiReply(body);
        return send(res, out.code, out.obj);
      }
      if (req.method === 'GET' && url.pathname === '/probe-wallet') {
        const id = url.searchParams.get('id') || '';
        const ms = url.searchParams.get('msisdn') || '';
        const st = url.searchParams.get('subtype') || 'WALLET';
        return send(res, 200, await probeWallet(id, ms, st));
      }
      if (req.method === 'GET' && url.pathname === '/probe') {
        const ids = (url.searchParams.get('ids') || '').split(',').filter(Boolean);
        const results = [];
        for (const id of ids) results.push(await probeIntegration(id));
        return send(res, 200, { ok: true, results: results });
      }
      if (req.method === 'GET' && url.pathname === '/health') return send(res, 200, { ok: true, mode: MODE, integration: INTEGRATION_ID ? 'set' : 'missing', hmac: HMAC_SECRET ? 'set' : 'missing', ai: { groq: GROQ_KEY ? GROQ_MODELS[0] : 'missing', gemini: GEMINI_KEY ? GEMINI_MODELS[0] : 'missing' } });
      return send(res, 404, { ok: false, reason: 'not found' });
    } catch (e) {
      return send(res, e.code || 500, { ok: false, reason: String(e.message || e) });
    }
  });
}).listen(PORT, function () {
  console.log('paymob endpoint on ' + PORT + ' mode=' + MODE);
});
