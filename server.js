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
const PUBLIC_URL = process.env.PUBLIC_URL || ('http://127.0.0.1:' + PORT);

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
        const target = entry ? (PUBLIC_URL + '/?paid=' + entry.id + '&status=' + entry.status) : (PUBLIC_URL + '/?paid=none');
        res.writeHead(302, { Location: target });
        return res.end();
      }
      const m = url.pathname.match(/^\/orders\/([a-f0-9]+)$/);
      if (req.method === 'GET' && m) {
        const db = load();
        const entry = db[m[1]];
        if (!entry) return send(res, 404, { ok: false, reason: 'unknown order' });
        return send(res, 200, { ok: true, id: entry.id, pack: entry.pack, coins: entry.coins, status: entry.status, mode: entry.mode });
      }
      if (req.method === 'POST' && url.pathname === '/ai') {
        const body = raw ? JSON.parse(raw) : {};
        const out = await aiReply(body);
        return send(res, out.code, out.obj);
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
