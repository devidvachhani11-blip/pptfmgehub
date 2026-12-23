// PPTFMGEHUB — private file gateway (Cloudflare Worker + R2)
//
//   GET    /api/file?key=...      members + admin: stream a private file
//   PUT    /api/upload?subject=&name=   admin only: upload a file, returns { key }
//   DELETE /api/file?key=...      admin only: delete a file
//   POST   /api/notify-payment    signed-in student: tell the admin on Telegram about a new payment
//
// Every call needs:  Authorization: Bearer <Firebase ID token>
// Members are verified by asking Firestore with the member's own token, so
// your Firestore security rules stay the single source of truth.

const JWK_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';
const MAX_UPLOAD_BYTES = 90 * 1024 * 1024; // 90 MB
const MIME = {
  pdf: 'application/pdf',
  apkg: 'application/octet-stream',
  zip: 'application/zip',
  png: 'image/png',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  webp: 'image/webp'
};

// Internal data kept in the same bucket. Only the admin can read these.
const RESERVED_PREFIXES = ['backups/', 'system/', 'tg-invites/', 'announce-queue/', 'gt-sessions/'];

class HttpError extends Error {
  constructor(status, message, code) { super(message); this.status = status; this.code = code; }
}

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }
  });
}

// ---------- Firebase ID token verification ----------
let jwkCache = { keys: null, exp: 0 };

async function getSigningKeys() {
  if (jwkCache.keys && Date.now() < jwkCache.exp) return jwkCache.keys;
  const res = await fetch(JWK_URL);
  if (!res.ok) throw new HttpError(503, 'Could not load signing keys');
  const data = await res.json();
  const m = /max-age=(\d+)/.exec(res.headers.get('cache-control') || '');
  jwkCache = { keys: data.keys, exp: Date.now() + (m ? Number(m[1]) * 1000 : 3600 * 1000) };
  return data.keys;
}

function b64urlToBytes(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function verifyIdToken(token, env) {
  const parts = token.split('.');
  if (parts.length !== 3) throw new HttpError(401, 'Invalid token');
  let header, payload;
  try {
    header = JSON.parse(new TextDecoder().decode(b64urlToBytes(parts[0])));
    payload = JSON.parse(new TextDecoder().decode(b64urlToBytes(parts[1])));
  } catch (e) {
    throw new HttpError(401, 'Invalid token');
  }
  if (header.alg !== 'RS256' || !header.kid) throw new HttpError(401, 'Invalid token');

  const keys = await getSigningKeys();
  const jwk = keys.find(k => k.kid === header.kid);
  if (!jwk) throw new HttpError(401, 'Unknown signing key');

  const key = await crypto.subtle.importKey(
    'jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']
  );
  const valid = await crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5', key, b64urlToBytes(parts[2]),
    new TextEncoder().encode(parts[0] + '.' + parts[1])
  );
  if (!valid) throw new HttpError(401, 'Bad token signature');

  const now = Math.floor(Date.now() / 1000);
  if (payload.aud !== env.PROJECT_ID) throw new HttpError(401, 'Wrong project');
  if (payload.iss !== 'https://securetoken.google.com/' + env.PROJECT_ID) throw new HttpError(401, 'Wrong issuer');
  if (!payload.exp || payload.exp < now) throw new HttpError(401, 'Session expired. Sign in again.');
  if (payload.iat && payload.iat > now + 300) throw new HttpError(401, 'Invalid token time');
  if (!payload.sub) throw new HttpError(401, 'Invalid token');
  if (!payload.email || payload.email_verified !== true) throw new HttpError(403, 'Verified email required');
  return payload;
}

async function requireUser(request, env) {
  const auth = request.headers.get('Authorization') || '';
  const m = /^Bearer\s+(.+)$/i.exec(auth);
  if (!m) throw new HttpError(401, 'Sign in required');
  const token = m[1];
  const payload = await verifyIdToken(token, env);
  const email = payload.email.toLowerCase();
  return { token, email, isAdmin: email === env.ADMIN_EMAIL.toLowerCase() };
}

// ---------- Membership (asks Firestore using the member's own token) ----------
const memberCache = new Map(); // email -> time until which "active" is trusted (positive results only)
const deviceCache = new Map(); // email|device -> time until which "registered" is trusted

const fsDoc = (env, path, user) => fetch('https://firestore.googleapis.com/v1/projects/' + env.PROJECT_ID +
  '/databases/(default)/documents/' + path, { headers: { Authorization: 'Bearer ' + user.token } });

// 'active' | 'expired' | 'none'. A member with no end date never expires.
async function memberStatus(user, env) {
  const hit = memberCache.get(user.email);
  if (hit && hit > Date.now()) return 'active';
  const res = await fsDoc(env, 'members/' + encodeURIComponent(user.email), user);
  if (res.status !== 200) return 'none';
  const f = ((await res.json()).fields) || {};
  const end = f.expiresAt && f.expiresAt.timestampValue ? Date.parse(f.expiresAt.timestampValue) : 0;
  if (end && end <= Date.now()) return 'expired';
  memberCache.set(user.email, Date.now() + 60 * 1000); // changes take effect within a minute
  return 'active';
}

// Each member may use a limited number of registered devices. The site registers a device on sign-in.
async function deviceAllowed(user, deviceId, env) {
  if (!/^[A-Za-z0-9-]{16,64}$/.test(deviceId || '')) return false;
  const key = user.email + '|' + deviceId;
  const hit = deviceCache.get(key);
  if (hit && hit > Date.now()) return true;
  const res = await fsDoc(env, 'devices/' + encodeURIComponent(user.email), user);
  if (res.status !== 200) return false;
  const f = ((await res.json()).fields) || {};
  const list = (f.list && f.list.arrayValue && f.list.arrayValue.values) || [];
  const ok = list.some(v => v.mapValue && v.mapValue.fields && v.mapValue.fields.id && v.mapValue.fields.id.stringValue === deviceId);
  if (ok) deviceCache.set(key, Date.now() + 60 * 1000);
  return ok;
}

// ---------- Helpers ----------
function cleanKey(raw) {
  const key = (raw || '').trim();
  if (!/^[a-z0-9][a-z0-9/_.-]{2,200}$/.test(key) || key.includes('..') || key.includes('//')) {
    throw new HttpError(400, 'Invalid file key');
  }
  return key;
}

function slug(s, fallback) {
  const out = String(s || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60);
  return out || fallback;
}

function randomId() {
  return Array.from(crypto.getRandomValues(new Uint8Array(5)))
    .map(b => b.toString(16).padStart(2, '0')).join('');
}

// ---------- Routes ----------
async function handleGet(request, env, url) {
  const user = await requireUser(request, env);
  if (!user.isAdmin) {
    const st = await memberStatus(user, env);
    if (st === 'expired') throw new HttpError(403, 'Your membership has ended. Renew to continue.', 'expired');
    if (st !== 'active') throw new HttpError(403, 'Premium members only', 'members');
    if (!(await deviceAllowed(user, request.headers.get('X-Device-Id'), env))) throw new HttpError(403, 'This device is not registered for your account.', 'device');
  }

  const key = cleanKey(url.searchParams.get('key'));
  if (!user.isAdmin && (RESERVED_PREFIXES.some(p => key.indexOf(p) === 0) || !MIME[key.split('.').pop()])) throw new HttpError(404, 'File not found');
  const obj = await env.FILES.get(key);
  if (!obj) throw new HttpError(404, 'File not found');

  const headers = new Headers();
  if (typeof obj.writeHttpMetadata === 'function') obj.writeHttpMetadata(headers);
  const ext = key.split('.').pop();
  if (!headers.get('Content-Type')) headers.set('Content-Type', MIME[ext] || 'application/octet-stream');
  headers.set('Cache-Control', 'private, no-store');
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Content-Security-Policy', 'sandbox');
  headers.set('Content-Disposition', 'attachment');
  return new Response(obj.body, { headers });
}

// Free PDFs: any signed-in user may read files under free-pdf/ only (premium files stay members-only)
async function handleFreeFile(request, env, url) {
  const user = await requireUser(request, env);
  const key = cleanKey(url.searchParams.get('key'));
  if (key.indexOf('free-pdf/') !== 0 || key.split('.').pop() !== 'pdf') throw new HttpError(404, 'File not found');
  const obj = await env.FILES.get(key);
  if (!obj) throw new HttpError(404, 'File not found');
  const headers = new Headers();
  headers.set('Content-Type', 'application/pdf');
  headers.set('Cache-Control', 'private, no-store');
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Content-Security-Policy', 'sandbox');
  headers.set('Content-Disposition', 'attachment');
  return new Response(obj.body, { headers });
}

// ---------- Free flashcards: signed-in users may read only the 2 cards per series the site lists in Firestore sample/freecards ----------
const freeCardsCache = { at: 0, keys: new Set() };
async function freeCardKeys(env) {
  if (Date.now() - freeCardsCache.at < 60 * 1000) return freeCardsCache.keys;
  const res = await fetch('https://firestore.googleapis.com/v1/projects/' + env.PROJECT_ID + '/databases/(default)/documents/sample/freecards');
  const keys = new Set();
  if (res.status === 200) {
    const f = ((await res.json()).fields) || {};
    const ser = (f.series && f.series.arrayValue && f.series.arrayValue.values) || [];
    ser.forEach(v => {
      const m = (v.mapValue && v.mapValue.fields) || {};
      const cs = (m.cards && m.cards.arrayValue && m.cards.arrayValue.values) || [];
      cs.slice(0, 2).forEach(c => { const cf = (c.mapValue && c.mapValue.fields) || {}; if (cf.key && cf.key.stringValue) keys.add(cf.key.stringValue); });
    });
  } else if (res.status !== 404) throw new HttpError(502, 'Could not read the free cards');
  freeCardsCache.at = Date.now(); freeCardsCache.keys = keys;
  return keys;
}
async function handleFreeCard(request, env, url) {
  await requireUser(request, env);
  const key = cleanKey(url.searchParams.get('key'));
  const ext = key.split('.').pop().toLowerCase();
  if (RESERVED_PREFIXES.some(p => key.indexOf(p) === 0) || ['png', 'jpg', 'jpeg', 'webp'].indexOf(ext) === -1) throw new HttpError(404, 'File not found');
  if (!(await freeCardKeys(env)).has(key)) throw new HttpError(404, 'File not found');
  const obj = await env.FILES.get(key);
  if (!obj) throw new HttpError(404, 'File not found');
  return new Response(obj.body, { headers: { 'Content-Type': MIME[ext], 'Cache-Control': 'private, max-age=300', 'X-Content-Type-Options': 'nosniff' } });
}


async function fsGetDoc(env, path) {
  const res = await fetch('https://firestore.googleapis.com/v1/projects/' + env.PROJECT_ID + '/databases/(default)/documents/' + path);
  if (res.status === 404) return null;
  if (!res.ok) throw new Error('Firestore ' + res.status);
  return await res.json();
}
function fsVal(v) {
  if (!v) return null;
  if ('stringValue' in v) return v.stringValue;
  if ('integerValue' in v) return Number(v.integerValue);
  if ('doubleValue' in v) return Number(v.doubleValue);
  if ('booleanValue' in v) return v.booleanValue;
  if (v.arrayValue) return (v.arrayValue.values || []).map(fsVal);
  if (v.mapValue) { const o = {}; Object.keys(v.mapValue.fields || {}).forEach(k => { o[k] = fsVal(v.mapValue.fields[k]); }); return o; }
  return null;
}

function dropFaq(raw) {
  return String(raw || '').split('\n').map(l => l.trim()).filter(Boolean).map(l => { const i = l.indexOf('|'); return i > 0 ? [l.slice(0, i).trim(), l.slice(i + 1).trim()] : null; }).filter(x => x && x[0] && x[1]).slice(0, 6);
}
// Free MCQs on a drop page. Saved by the admin as JSON text: [{q, o:[...], a:index, e}]. Up to 10 are shown.
function dropMcqs(raw) {
  let arr = [];
  try { arr = JSON.parse(String(raw || '[]')); } catch (e) { return []; }
  if (!Array.isArray(arr)) return [];
  return arr.map(x => ({ q: String((x && x.q) || ''), o: Array.isArray(x && x.o) ? x.o.map(String) : [], a: Number(x && x.a), e: String((x && x.e) || '') }))
    .filter(x => x.q && x.o.length >= 2 && x.o.length <= 6 && Number.isInteger(x.a) && x.a >= 0 && x.a < x.o.length).slice(0, 10);
}
function dropPreviews(raw) {
  return String(raw || '').split('\n').map(l => l.trim()).filter(k => /^drop-previews\/[a-z0-9._-]+\.(png|jpg|jpeg|webp)$/i.test(k)).slice(0, 3);
}
const PV_CSS = '<style>.pvs{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px;margin:16px 0 6px}.pvs img{width:100%;height:auto;border-radius:10px;border:1px solid #e3e3e3;display:block;background:#f4f4f4}.pvn{font-size:12.5px;color:#666;margin:2px 0 12px}</style>';
async function handleDropPreview(env, key) {
  const k = decodeURIComponent(key || '');
  if (!/^drop-previews\/[a-z0-9._-]+\.(png|jpg|jpeg|webp)$/i.test(k)) return new Response('Not found', { status: 404 });
  const o = await env.FILES.get(k);
  if (!o) return new Response('Not found', { status: 404 });
  const ext = k.split('.').pop().toLowerCase();
  return new Response(o.body, { headers: { 'Content-Type': ext === 'png' ? 'image/png' : ext === 'webp' ? 'image/webp' : 'image/jpeg', 'Cache-Control': 'public, max-age=86400', 'X-Content-Type-Options': 'nosniff' } });
}
async function dropPage(env, url, slug) {
  const site = siteOf(env, url);
  const n = (await allPublished(env)).find(x => x.section === 'drops' && x.slug === slug);
  if (!n) return dropNotFound(site);
  const path = '/drops/' + n.slug;
  const faq = dropFaq(n.faq);
  const pv = dropPreviews(n.previews);
  const mcqs = dropMcqs(n.mcq);
  const others = (await allPublished(env)).filter(x => x.section === 'drops' && x.id !== n.id).slice(0, 4);
  const body = '<div class="crumbs"><a href="/">Home</a> › <a href="/drops">Premium drops</a> › ' + h(clip(n.title, 50)) + '</div>' +
    '<span class="pill g">Premium drop</span><span class="meta">' + (n.date ? 'Added: ' + h(niceDate(n.date)) : '') + '</span>' +
    '<h1>' + h(n.title) + '</h1><p class="lead">' + h(n.summary) + '</p>' + (pv.length ? PV_CSS + '<div class="pvs">' + pv.map((k, i) => '<img src="/dp/' + h(k) + '" alt="' + h(clip(n.title, 70)) + ' preview page ' + (i + 1) + '" loading="' + (i ? 'lazy' : 'eager') + '" width="600" height="848">').join('') + '</div><p class="pvn">Free preview pages. The complete file is inside Premium.</p><div class="cta-row" style="margin-bottom:14px"><a class="btn" href="/#pricing">Go Premium</a><a class="btn" style="background:#fff" href="/?src=drop-' + h(n.slug) + '#freeHub">Try free first</a></div>' : '') + '<div class="body">' + renderBody(n.body) + '</div>' +
    (mcqs.length ? '<h2>Free practice MCQs</h2><p class="meta">Try each question first, then open the answer. ' + mcqs.length + ' free questions from this resource.</p>' + mcqs.map((m, i) => mcqHtml((i + 1) + '. ' + m.q, m.o, m.a, m.e)).join('') : '') +
    (faq.length ? '<h2>Frequently asked questions</h2>' + faq.map(f => '<p><strong>' + h(f[0]) + '</strong><br>' + h(f[1]) + '</p>').join('') : '') +
    '<div class="cta"><b>Get the full resource in Premium</b><p>This page shows a short preview. The complete file, with the rest of the library, is inside PPTFMGEHUB Premium.</p><div class="cta-row"><a class="btn" href="/#pricing">Go Premium</a><a class="btn" style="background:#fff" href="/?src=drop-' + h(n.slug) + '#freeHub">Try free first</a></div></div>' +
    (others.length ? '<h2>More Premium drops</h2>' + others.map(o => '<a class="item" href="/drops/' + h(o.slug) + '"><span class="pill g">Premium drop</span><b>' + h(o.title) + '</b><span class="s">' + h(clip(o.summary, 110)) + '</span></a>').join('') : '');
  const ld = [{ '@context': 'https://schema.org', '@type': 'Article', headline: clip(n.title, 110), description: clip(n.summary, 200), image: pv.length ? pv.map(k => site + '/dp/' + k) : undefined, datePublished: n.date || undefined, dateModified: (n.updatedAt || n.date || '').slice(0, 10) || undefined, mainEntityOfPage: site + path, author: orgLd(site), publisher: orgLd(site) },
    crumbLd(site, [['Home', '/'], ['Premium drops', '/drops'], [clip(n.title, 60), path]])];
  if (faq.length) ld.push({ '@context': 'https://schema.org', '@type': 'FAQPage', mainEntity: faq.map(f => ({ '@type': 'Question', name: f[0], acceptedAnswer: { '@type': 'Answer', text: f[1] } })) });
  if (mcqs.length) ld.push({ '@context': 'https://schema.org', '@type': 'Quiz', name: clip(n.title, 100) + ': free practice MCQs', educationalLevel: 'Medical licensing exam (FMGE)', about: { '@type': 'Thing', name: clip(n.title, 100) },
    hasPart: mcqs.map(m => ({ '@type': 'Question', eduQuestionType: 'Multiple choice', name: m.q, text: m.q,
      suggestedAnswer: m.o.filter((o, k) => k !== m.a).map(o => ({ '@type': 'Answer', text: o })),
      acceptedAnswer: { '@type': 'Answer', text: m.o[m.a], comment: m.e ? { '@type': 'Comment', text: m.e } : undefined } })) });
  return htmlResponse(shell(site, { title: clip(n.title, 60) + ' | PPTFMGEHUB', desc: clip(n.summary || n.title, 160), path, ogType: 'article', body, ld }));
}
async function dropsHubPage(env, url) {
  const site = siteOf(env, url);
  const list = (await allPublished(env)).filter(x => x.section === 'drops');
  const faq = [
    ['Where can I get FMGE PDFs and notes?', 'PPTFMGEHUB shares new high-yield PDFs and notes for FMGE. Each page here shows a free preview, and the complete files are inside Premium.'],
    ['Is there anything free?', 'Yes. Sign in with Gmail on the home page for the free section: 20 practice questions every day, a weekly mock test and a new short high-yield PDF every week.'],
    ['How often are new PDFs added?', 'New drops are added regularly. Premium members get more PDFs every week than the free section.'],
    ['What are PYT sheets?', 'PYT means Previous Year Topics. A PYT sheet lists the topics FMGE asked most often in past years, with the key points to revise for each.']
  ];
  const body = '<div class="crumbs"><a href="/">Home</a> › Premium drops</div>' +
    '<h1>FMGE PDFs, notes and high-yield sheets</h1>' +
    '<p class="lead">Every new PDF and high-yield sheet we add for FMGE, with a free preview on each page. The complete files are inside PPTFMGEHUB Premium.</p>' +
    (list.length ? list.map(n => '<a class="item" href="/drops/' + h(n.slug) + '"><span class="pill g">Premium drop</span><span class="meta">' + h(niceDate(n.date)) + '</span><b>' + h(n.title) + '</b><span class="s">' + h(clip(n.summary, 150)) + '</span></a>').join('') : '<p>New drops will appear here soon.</p>') +
    '<h2>Frequently asked questions</h2>' + faq.map(f => '<p><strong>' + h(f[0]) + '</strong><br>' + h(f[1]) + '</p>').join('') +
    '<div class="cta"><b>Want every PDF in one place?</b><p>Premium has the full library, question bank, tests and flashcards. Or start free with 20 questions a day.</p><div class="cta-row"><a class="btn" href="/#pricing">Go Premium</a><a class="btn" style="background:#fff" href="/#freeHub">Try free first</a></div></div>';
  const ld = [crumbLd(site, [['Home', '/'], ['Premium drops', '/drops']]),
    { '@context': 'https://schema.org', '@type': 'FAQPage', mainEntity: faq.map(f => ({ '@type': 'Question', name: f[0], acceptedAnswer: { '@type': 'Answer', text: f[1] } })) }];
  if (list.length) ld.push({ '@context': 'https://schema.org', '@type': 'ItemList', itemListElement: list.slice(0, 50).map((n, i) => ({ '@type': 'ListItem', position: i + 1, url: site + '/drops/' + n.slug, name: n.title })) });
  return htmlResponse(shell(site, { title: 'FMGE PDFs, Notes & High-Yield Sheets | PPTFMGEHUB',
    desc: 'FMGE PDFs, notes and high-yield PYT sheets with a free preview on every page. Full files inside PPTFMGEHUB Premium.', path: '/drops', noindex: !list.length, body, ld }));
}
function dropNotFound(site) {
  return htmlResponse(shell(site, { title: 'Page not found | PPTFMGEHUB', desc: 'This page was not found.', path: '/', noindex: true,
    body: '<h1>Page not found</h1><p class="lead">That page does not exist or is no longer published.</p><p><a href="/">Back to home</a></p>' }), 404);
}

async function handleUpload(request, env, url) {
  const user = await requireUser(request, env);
  if (!user.isAdmin) throw new HttpError(403, 'Admin only');

  const name = url.searchParams.get('name') || '';
  const dot = name.lastIndexOf('.');
  const ext = dot > -1 ? name.slice(dot + 1).toLowerCase() : '';
  if (!MIME[ext]) throw new HttpError(400, 'Allowed files: ' + Object.keys(MIME).join(', '));

  const size = parseInt(request.headers.get('Content-Length') || '0', 10);
  if (!size) throw new HttpError(411, 'Empty or unknown file size');
  if (size > MAX_UPLOAD_BYTES) throw new HttpError(413, 'File is larger than 90 MB');
  if (!request.body) throw new HttpError(400, 'No file received');

  const folder = slug(url.searchParams.get('subject'), 'misc');
  const base = slug(name.slice(0, dot > -1 ? dot : name.length), 'file');
  const key = folder + '/' + base + '-' + randomId() + '.' + ext;

  await env.FILES.put(key, request.body, { httpMetadata: { contentType: MIME[ext] } });
  return json({ key });
}

// ---------- Telegram alert for a new payment ----------
// Needs two secrets in Cloudflare: TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID. Without them the site works as before.
const notifiedUtr = new Map();   // utr -> time, so one payment alerts once
const lastNotify = new Map();    // email -> time, so nobody can flood the admin

function trimMap(m, max) { if (m.size > max) { const first = m.keys().next().value; m.delete(first); } }

async function handleNotify(request, env, url) {
  const user = await requireUser(request, env);
  let body = null;
  try { body = await request.json(); } catch (e) { throw new HttpError(400, 'Bad request'); }
  const utr = String((body && body.utr) || '');
  if (!/^[0-9]{12}$/.test(utr)) throw new HttpError(400, 'Invalid UTR');
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return json({ ok: false, reason: 'not configured' });
  if (notifiedUtr.has(utr)) return json({ ok: true, duplicate: true });
  const last = lastNotify.get(user.email);
  if (last && Date.now() - last < 15000) throw new HttpError(429, 'Please wait a moment');

  // Read the payment with the student's own token: Firestore rules only let them read their own
  const res = await fetch('https://firestore.googleapis.com/v1/projects/' + env.PROJECT_ID +
    '/databases/(default)/documents/payments/' + utr, { headers: { Authorization: 'Bearer ' + user.token } });
  if (res.status !== 200) throw new HttpError(404, 'Payment not found');
  const f = (await res.json()).fields || {};
  const val = (k) => { const v = f[k]; return v ? (v.stringValue !== undefined ? v.stringValue : v.integerValue !== undefined ? v.integerValue : v.doubleValue !== undefined ? v.doubleValue : '') : ''; };
  if (String(val('email')).toLowerCase() !== user.email || String(val('status')) !== 'pending') throw new HttpError(403, 'Not allowed');

  const text = 'New payment to check\n\n' +
    'Amount: Rs ' + val('amount') + '\n' +
    'UTR: ' + utr + '\n' +
    'Name: ' + (val('name') || '-') + '\n' +
    'Email: ' + user.email + '\n\n' +
    'Match the UTR in your UPI app, then approve it in the admin panel.';
  notifiedUtr.set(utr, Date.now()); trimMap(notifiedUtr, 500);
  lastNotify.set(user.email, Date.now()); trimMap(lastNotify, 500);
  const tg = await fetch('https://api.telegram.org/bot' + env.TELEGRAM_BOT_TOKEN + '/sendMessage', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      chat_id: env.TELEGRAM_CHAT_ID, text, disable_web_page_preview: true,
      reply_markup: { inline_keyboard: [[{ text: 'Open admin panel', url: url.origin + '/admin.html' }]] }
    })
  });
  if (!tg.ok) { notifiedUtr.delete(utr); console.error('Telegram alert failed', tg.status); throw new HttpError(502, 'Could not send the alert'); }
  return json({ ok: true });
}

async function handleDelete(request, env, url) {
  const user = await requireUser(request, env);
  if (!user.isAdmin) throw new HttpError(403, 'Admin only');
  const key = cleanKey(url.searchParams.get('key'));
  await env.FILES.delete(key);
  return json({ deleted: key });
}


// ---------- Public news and counselling pages ----------
// Rendered here on the server, so search engines get real HTML. The content comes from the
// "news" collection in Firestore (anyone may read published items, only the admin may write).
const NEWS_CATEGORIES = ['Government', 'NBEMS', 'INICET', 'Seat matrix', 'Exam notice', 'Other'];
const COUNSELLING_CATEGORIES = ['Central (MCC)', 'State counselling', 'Seat matrix', 'Dates and rounds', 'Documents', 'Other'];
const LEGACY_COUNSELLING_CATS = ['MCC', 'State counselling', 'Seat matrix'];   // items saved before the Counselling section existed
const TIP_CATEGORIES = ['Study plan', 'Revision', 'Mock tests and PYQs', 'Subject tips', 'Exam day', 'Motivation'];
const FRESH_SECONDS = 120;

function h(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
// ---------- Coming soon mode ----------
// COMING_SOON = "1" (in wrangler.toml) hides the home page and every page except News, Counselling and Study tips.
// Nothing is deleted. Set it to "0" to show the whole website again.
const isOn = (v) => /^(1|true|on|yes)$/i.test(String(v || '').trim());
function siteOf(env, url) {
  const s = new String(String(env.SITE_URL || url.origin).replace(/\/$/, ''));
  s.soon = isOn(env.COMING_SOON);
  return s;
}
const PREVIEW_COOKIE = 'ppt_preview';
async function previewHash(key) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(key) + '|ppt-preview'));
  return Array.from(new Uint8Array(d)).map(b => b.toString(16).padStart(2, '0')).join('');
}
function sameText(a, b) { a = String(a); b = String(b); let r = a.length ^ b.length; for (let i = 0; i < Math.max(a.length, b.length); i++) r |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0); return r === 0; }
// Visiting /?preview=YOUR_KEY lets you (only) see the real website while Coming soon is on. /?preview=off ends it.
async function previewParam(env, url) {
  if (!url.searchParams.has('preview')) return null;
  const v = url.searchParams.get('preview') || '';
  const headers = new Headers({ Location: url.origin + '/', 'Cache-Control': 'no-store' });
  if (v === 'off') headers.append('Set-Cookie', PREVIEW_COOKIE + '=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax');
  else if (env.PREVIEW_KEY && String(env.PREVIEW_KEY).length >= 6 && sameText(v, env.PREVIEW_KEY)) headers.append('Set-Cookie', PREVIEW_COOKIE + '=' + await previewHash(env.PREVIEW_KEY) + '; Path=/; Max-Age=43200; HttpOnly; Secure; SameSite=Lax');
  return new Response(null, { status: 302, headers });
}
async function hasPreview(request, env) {
  if (!env.PREVIEW_KEY || String(env.PREVIEW_KEY).length < 6) return false;
  const m = new RegExp('(?:^|;\\s*)' + PREVIEW_COOKIE + '=([a-f0-9]{64})').exec(request.headers.get('Cookie') || '');
  return !!m && sameText(m[1], await previewHash(env.PREVIEW_KEY));
}
// Cloudflare Web Analytics (free, no cookies). Counts page views on the public pages.
const CF_BEACON = '<script async src="https://www.googletagmanager.com/gtag/js?id=G-7JTPVTWRSQ"></script><script>window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments);}gtag("js",new Date());gtag("config","G-7JTPVTWRSQ");</script>';   // Google Analytics (G-7JTPVTWRSQ) for every page this worker builds

function soonPage(env, url) {
  const site = String(siteOf(env, url));
  const css = '*{box-sizing:border-box}body{margin:0;min-height:100vh;font-family:Poppins,system-ui,sans-serif;color:#fff;background:radial-gradient(800px 460px at 88% -5%,rgba(244,166,186,.22),transparent 62%),radial-gradient(700px 520px at -5% 105%,rgba(15,143,131,.30),transparent 60%),#2A292F;display:flex;align-items:center;justify-content:center;padding:28px 20px}' +
    '.box{max-width:520px;width:100%;text-align:center}.lg{display:block;margin:0 auto;width:150px;height:150px;border-radius:50%;box-shadow:0 0 0 2px rgba(244,166,186,.6),0 14px 40px rgba(0,0,0,.4)}' +
    '.tag{display:inline-block;margin:22px 0 10px;background:#F29BB3;color:#2A292F;font-weight:800;font-size:12px;letter-spacing:1.4px;padding:6px 14px;border-radius:8px}' +
    'h1{margin:6px 0 8px;font-size:40px;line-height:1.1;font-weight:800}h1 span{color:#F29BB3}p{margin:0 auto 22px;max-width:420px;color:#E6D9DF;font-size:15.5px;line-height:1.6}' +
    '.row{display:flex;flex-direction:column;gap:10px;margin:0 auto;max-width:340px}.b{display:block;padding:14px 18px;border-radius:14px;font-weight:700;font-size:15px;text-decoration:none;text-align:center}' +
    '.g{background:linear-gradient(135deg,#F2A0B5,#F9CBD7);color:#2A292F}.o{border:1.5px solid rgba(255,255,255,.35);color:#fff}.f{margin-top:28px;font-size:12.5px;letter-spacing:1.6px;text-transform:uppercase;color:#F29BB3;font-weight:700}';
  const html = '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
    '<title>PPTFMGEHUB Premium | Coming soon</title><meta name="description" content="PPTFMGEHUB Premium for FMGE is coming soon. Read the study tips meanwhile.">' +
    '<meta name="robots" content="noindex,follow"><link rel="canonical" href="' + h(site) + '/"><meta name="theme-color" content="#2A292F">' +
    '<meta property="og:title" content="PPTFMGEHUB Premium | Coming soon"><meta property="og:image" content="' + h(site) + '/icon-512.png">' +
    '<link rel="icon" href="/icon-192.png"><link rel="preconnect" href="https://fonts.googleapis.com"><link href="https://fonts.googleapis.com/css2?family=Poppins:wght@400;500;600;700;800&display=swap" rel="stylesheet">' +
    '<style>' + css + '</style>' + CF_BEACON + '</head><body><main class="box">' +
    '<div class="tag">FMGE</div><h1>Coming <span>soon</span></h1>' +
    '<p>Notes, tests and revision tools are getting ready. Until then, read the latest news and counselling updates.</p>' +
    '<div class="row"><a class="b o" href="/study-tips">Study tips</a><a class="b o" href="mailto:neetpghub111@gmail.com">Email us</a></div>' +
    '<div class="f">Pray. Patience. Trust.</div></main></body></html>';
  return new Response(html, { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'strict-origin-when-cross-origin' } });
}
// In Coming soon mode: the home page shows the Coming soon page; the other hidden pages send visitors back to it.
function soonRoute(request, env, url) {
  const p = url.pathname;
  if (p === '/' || p === '/index.html') return soonPage(env, url);
  if (POLICIES[p]) return new Response(null, { status: 302, headers: { Location: url.origin + '/', 'Cache-Control': 'no-store' } });
  return null;
}

function fsEq(field, value) {
  return { fieldFilter: { field: { fieldPath: field }, op: 'EQUAL', value: typeof value === 'boolean' ? { booleanValue: value } : { stringValue: value } } };
}
function decodeNews(doc) {
  const f = doc.fields || {};
  const s = (k) => (f[k] && f[k].stringValue !== undefined ? f[k].stringValue : '');
  const t = (k) => (f[k] && f[k].timestampValue ? f[k].timestampValue : '');
  const date = s('date');
  const n = {
    id: doc.name.split('/').pop(), title: s('title'), slug: s('slug'), type: s('type') || 'update',
    category: s('category') || 'Other', summary: s('summary'), body: s('body'),
    sourceUrl: s('sourceUrl'), sourceName: s('sourceName'), date, faq: s('faq'), mcq: s('mcq'), previews: s('previews'),
    pinned: !!(f.pinned && f.pinned.booleanValue),
    updatedAt: t('updatedAt') || t('createdAt') || (date ? date + 'T00:00:00Z' : '')
  };
  // Which page it belongs to: news, counselling or tips. Older items without the field are sorted by their type and category.
  const raw = s('section');
  if (n.type === 'tip' || raw === 'tips') n.section = 'tips';
  else if (raw === 'drops') n.section = 'drops';
  else if (raw === 'news' || raw === 'counselling') n.section = raw;
  else if (n.slug === 'counselling') n.section = 'counselling';
  else if (n.type === 'guide') n.section = 'news';
  else n.section = LEGACY_COUNSELLING_CATS.indexOf(n.category) > -1 ? 'counselling' : 'news';
  if (n.section === 'counselling' && n.category === 'MCC') n.category = 'Central (MCC)';
  return n;
}
async function fsNews(env, filters) {
  const body = { structuredQuery: { from: [{ collectionId: 'news' }], where: filters.length === 1 ? filters[0] : { compositeFilter: { op: 'AND', filters } }, limit: 300 } };
  const res = await fetch('https://firestore.googleapis.com/v1/projects/' + env.PROJECT_ID + '/databases/(default)/documents:runQuery', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
  });
  if (!res.ok) throw new Error('Firestore ' + res.status);
  return (await res.json()).filter(r => r.document).map(r => decodeNews(r.document));
}
function sortNews(list) {
  return list.slice().sort((a, b) => (b.date || '').localeCompare(a.date || '') || (b.updatedAt || '').localeCompare(a.updatedAt || ''));
}
const allPublished = (env) => fsNews(env, [fsEq('published', true)]).then(sortNews);

// Fresh for two minutes, and an older copy is kept as a fallback if Firestore is down
async function cachedPage(request, ttl, produce) {
  if (request.__preview) return await produce();
  const cache = caches.default;
  const key = new Request(new URL(request.url).href, { method: 'GET' });
  const hit = await cache.match(key);
  const shortLived = (r, secs) => { const o = new Response(r.body, r); o.headers.set('Cache-Control', 'public, max-age=' + secs); return o; };
  if (hit && (Date.now() - Number(hit.headers.get('x-cached-at') || 0)) / 1000 < ttl) return shortLived(hit, ttl);
  try {
    const res = await produce();
    if (res.status !== 200) return res;
    const text = await res.text();
    const headers = new Headers(res.headers);
    headers.set('x-cached-at', String(Date.now()));
    headers.set('Cache-Control', 'public, max-age=86400');
    await cache.put(key, new Response(text, { status: 200, headers }));
    const out = new Headers(res.headers);
    out.set('Cache-Control', 'public, max-age=' + ttl);
    return new Response(text, { status: 200, headers: out });
  } catch (e) {
    if (hit) return shortLived(hit, 60);
    throw e;
  }
}

// Body text: "## Heading", "- bullet", blank line between paragraphs, **bold**, [text](https://link)
function inlineFmt(raw) {
  let t = h(raw);
  t = t.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, (m, label, href) => '<a href="' + href + '" target="_blank" rel="noopener">' + label + '</a>');
  return t.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
}
function renderBody(text) {
  const out = [];
  String(text || '').replace(/\r/g, '').split(/\n{2,}/).forEach(block => {
    const lines = block.split('\n').map(l => l.trim()).filter(Boolean);
    if (!lines.length) return;
    if (lines.every(l => /^[-*] /.test(l))) { out.push('<ul>' + lines.map(l => '<li>' + inlineFmt(l.slice(2)) + '</li>').join('') + '</ul>'); return; }
    if (/^## /.test(lines[0])) {
      out.push('<h2>' + inlineFmt(lines[0].slice(3)) + '</h2>');
      const rest = lines.slice(1);
      if (rest.length) out.push(rest.every(l => /^[-*] /.test(l)) ? '<ul>' + rest.map(l => '<li>' + inlineFmt(l.slice(2)) + '</li>').join('') + '</ul>' : '<p>' + rest.map(inlineFmt).join('<br>') + '</p>');
      return;
    }
    out.push('<p>' + lines.map(inlineFmt).join('<br>') + '</p>');
  });
  return out.join('\n');
}
function niceDate(d) {
  const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(d || '');
  if (!m) return '';
  return new Date(Date.UTC(+m[1], +m[2] - 1, +m[3])).toLocaleDateString('en-IN', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' });
}
const clip = (s, n) => (String(s).length > n ? String(s).slice(0, n - 1).trimEnd() + '…' : String(s));

const NEWS_CSS = `*{box-sizing:border-box}body{margin:0;font-family:'Poppins',system-ui,sans-serif;background:#FFF3F6;color:#2B2A30;-webkit-font-smoothing:antialiased;line-height:1.6}
a{color:#0F8F83}header.top{background:#2A292F;position:sticky;top:0;z-index:5}header.top .in{max-width:1000px;margin:0 auto;padding:12px 18px;display:flex;align-items:center;justify-content:space-between;gap:10px}
.brand{font-weight:800;color:#fff;text-decoration:none;font-size:16px;display:inline-flex;align-items:center}.brand i{font-style:normal;color:#F29BB3;margin:0 4px}
nav.m{display:flex;gap:18px;align-items:center}nav.m a{color:#D9C9D0;text-decoration:none;font-size:14px;font-weight:500}nav.m a:hover{color:#fff}
.btn{display:inline-block;background:linear-gradient(135deg,#F2A0B5,#F9CBD7);color:#2A292F!important;font-weight:700;text-decoration:none;border-radius:20px;padding:8px 16px;font-size:13px}
main{max-width:760px;margin:0 auto;padding:26px 18px 70px}.crumbs{font-size:12.5px;color:#857A81;margin-bottom:14px}.crumbs a{color:#857A81}
h1{font-size:clamp(26px,5vw,36px);line-height:1.18;color:#2A292F;margin:6px 0 10px;letter-spacing:-.3px}h2{font-size:20px;color:#2A292F;margin:26px 0 6px}
.pill{display:inline-block;background:#F6E9EE;color:#4A4850;font-size:12px;font-weight:700;border-radius:10px;padding:3px 10px;margin-right:6px}.pill.g{background:#FFF0F4;color:#A3405F}.pill.t{background:#DDF3EF;color:#0B6F66}
.meta{font-size:13px;color:#857A81}.lead{font-size:16.5px;color:#4B4249;margin:10px 0 4px}.body p,.body li{font-size:16px}.body ul{padding-left:22px}
.body h2{margin-top:24px}.body p,.body li{line-height:1.65}.src{background:#fff;border:1px solid #F1D3DC;border-left:4px solid #0F8F83;border-radius:12px;padding:12px 14px;margin:22px 0;font-size:14px}
.cta{background:#2A292F;color:#fff;border-radius:18px;padding:22px;margin:30px 0;text-align:center}.cta b{display:block;font-size:19px;margin-bottom:6px}.cta p{color:#CDBFC6;margin:0 0 14px;font-size:14px}
.item{display:block;background:#fff;border:1px solid #F1D3DC;border-radius:14px;padding:14px 16px;margin-bottom:10px;text-decoration:none;color:inherit}.item:hover{border-color:#0F8F83}
.item b{display:block;color:#2A292F;font-size:16px;margin:6px 0 2px}.item span.s{font-size:14px;color:#5B4F55}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin:14px 0 18px}.chips a{background:#fff;border:1.5px solid #F1D3DC;color:#5B4F55;text-decoration:none;border-radius:20px;padding:6px 13px;font-size:13px;font-weight:600}.chips a.on{background:#2A292F;color:#fff;border-color:#2A292F}
.note{font-size:12.5px;color:#857A81;margin-top:26px}footer{background:#2A292F;color:#CDBFC6;text-align:center;padding:26px 16px;font-size:13px}footer a{color:#F29BB3;margin:0 8px;text-decoration:none}
details.menu{display:none;position:relative}details.menu summary{list-style:none;cursor:pointer;width:40px;height:36px;border:1.5px solid rgba(255,255,255,.3);border-radius:10px;display:grid;place-items:center;color:#fff}
details.menu summary::-webkit-details-marker{display:none}details.menu[open] summary{background:rgba(255,255,255,.12)}
details.menu .panel{position:absolute;right:0;top:calc(100% + 12px);width:min(84vw,270px);background:#2A292F;border:1px solid rgba(244,166,186,.55);border-radius:16px;padding:6px;box-shadow:0 16px 38px rgba(0,0,0,.4)}
details.menu .panel a{display:block;color:#E6EBF5;text-decoration:none;padding:13px 14px;border-radius:10px;font-size:15px;font-weight:500}details.menu .panel a:hover{background:rgba(255,255,255,.08)}
details.menu .panel hr{border:0;border-top:1px solid rgba(255,255,255,.12);margin:4px 6px}
@media(max-width:560px){nav.m a.hide{display:none}details.menu{display:block}.brand i,.brand .pr{display:none}nav.m{gap:10px}header.top .in{padding:12px 14px}}
.btn{white-space:nowrap;line-height:1.3}footer a{white-space:nowrap;display:inline-block;margin-bottom:4px}footer .legal{margin-top:6px}footer .legal a{font-size:12.5px;opacity:.9}.cta-row{display:flex;flex-wrap:wrap;gap:10px;justify-content:center}
@media(max-width:560px){header.top .btn{padding:8px 13px;font-size:12.5px}.cta-row{flex-direction:column;align-items:stretch}.cta-row .btn{display:block;text-align:center;padding:12px 16px;font-size:14px}}
/* long links, URLs and wide tables must never push the page sideways on a phone */html{overflow-x:hidden}body{overflow-wrap:anywhere}main,.body,.src,.item,.lead,.crumbs,.note,.cta{max-width:100%;min-width:0}.body a,.src a,.item,.crumbs,h1,h2,p,li{overflow-wrap:anywhere;word-break:break-word}.body img,main img{max-width:100%;height:auto}.body table,.body pre{display:block;max-width:100%;overflow-x:auto}
@media(max-width:350px){.brand{font-size:12.5px}.brand img{width:26px!important;height:26px!important;margin-right:6px!important}header.top .in{padding:10px 10px;gap:6px}header.top .btn{padding:7px 10px;font-size:12px}nav.m{gap:6px}details.menu summary{width:34px}}`;

function shell(site, o) {
  return soonify(site, shellFull(site, o));
}
function soonify(site, html) {
  if (!site.soon) return html;
  const drop = (s, x) => s.split(x).join('');      // every copy, not just the first
  let out = html;
  [ '<a class="hide" href="/calculators">Calculators</a>', '<a href="/calculators">Calculators</a>', '<a class="hide" href="/sign">Signs</a>', '<a href="/sign">Clinical signs</a>',
    '<a href="/#features">What you get</a>',
    '<a href="/#pricing">Pricing</a>',
    '<a href="/#faq">FAQ</a>',
    '<hr><a href="/" style="color:#F29BB3;font-weight:700">Member sign in</a>'
  ].forEach(x => { out = drop(out, x); });
  return out
    .replace(/<a class="btn" href="[^"]*">Go Premium<\/a>/g, '')
    .replace(/<div class="legal">.*?<\/div>/g, '')
    .replace(/<div class="cta"><b>Preparing for FMGE\?<\/b>.*?<\/div>/g, '');
}
function shellFull(site, o) {
  const canonical = site + (o.path || '/');
  const ld = (o.ld || []).map(x => '<script type="application/ld+json">' + JSON.stringify(x).replace(/</g, '\\u003c') + '</script>').join('\n');
  return '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
    '<title>' + h(o.title) + '</title><meta name="description" content="' + h(o.desc) + '">' +
    '<link rel="canonical" href="' + h(canonical) + '">' +
    (o.noindex ? '<meta name="robots" content="noindex,follow">' : '<meta name="robots" content="index,follow,max-image-preview:large">') +
    '<meta property="og:type" content="' + (o.ogType || 'website') + '"><meta property="og:title" content="' + h(o.title) + '"><meta property="og:description" content="' + h(o.desc) + '"><meta property="og:url" content="' + h(canonical) + '"><meta property="og:site_name" content="PPTFMGEHUB">' +
    '<meta name="twitter:card" content="summary"><meta name="theme-color" content="#2A292F">' +
    '<link rel="preconnect" href="https://fonts.googleapis.com"><link href="https://fonts.googleapis.com/css2?family=Poppins:wght@400;500;600;700;800&display=swap" rel="stylesheet">' +
    '<style>' + NEWS_CSS + '</style>' + ld + CF_BEACON + '</head><body>' +
    '<header class="top"><div class="in"><a class="brand" href="/"><img src="/logo-96.png" width="30" height="30" alt="" style="border-radius:50%;vertical-align:middle;margin-right:8px">PPTFMGEHUB<i>&middot;</i><span class="pr">Premium</span></a><nav class="m"><a class="hide" href="/study-tips">Study tips</a><a class="hide" href="/sign">Signs</a><a class="btn" href="/#join">Go Premium</a>' +
      '<details class="menu"><summary aria-label="Menu"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg></summary><div class="panel">' +
      '<a href="/">Home</a><a href="/#features">What you get</a><a href="/#pricing">Pricing</a><a href="/study-tips">Study tips</a><a href="/sign">Clinical signs</a><a href="/#faq">FAQ</a><hr><a href="/" style="color:#F29BB3;font-weight:700">Member sign in</a></div></details></nav></div></header>' +
    '<main>' + o.body + '</main>' +
    '<footer><div><a href="/">Home</a><a href="/study-tips">Study tips</a><a href="/sign">Clinical signs</a><a href="/#pricing">Pricing</a></div><div class="legal"><a href="/terms">Terms</a><a href="/privacy">Privacy</a><a href="/refund">Refunds</a></div><p>Study support only. Please cross-check with standard books.</p></footer><script>document.addEventListener("click",function(e){var d=document.querySelector("details.menu");if(d&&d.open&&!d.contains(e.target))d.open=false;});</script></body></html>';
}
function ctaBox() {
  return '<div class="cta"><b>Preparing for FMGE?</b><p>Notes, PYQs, flash cards and timed tests, released step by step.</p><a class="btn" href="/#join">Go Premium</a></div>';
}
function htmlResponse(html, status) {
  return new Response(html, { status: status || 200, headers: { 'Content-Type': 'text/html; charset=utf-8', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'strict-origin-when-cross-origin' } });
}
function notFoundPage(site) {
  return htmlResponse(shell(site, { title: 'Page not found | PPTFMGEHUB', desc: 'This page was not found.', path: '/news', noindex: true,
    body: '<h1>Page not found</h1><p class="lead">That update does not exist or is no longer published.</p><p><a href="/news">See all updates</a></p>' }), 404);
}
function pathOf(n) {
  if (n.section === 'drops') return '/drops/' + h(n.slug);
  if (n.section === 'tips') return '/study-tips/' + h(n.slug);
  if (n.section === 'counselling') return n.slug === 'counselling' ? '/counselling' : '/counselling/' + h(n.slug);
  return '/news/' + h(n.slug);
}
function itemCard(n) {
  return '<a class="item" href="' + pathOf(n) + '"><span class="pill' + (n.type === 'guide' ? ' g' : n.section === 'tips' ? ' t' : '') + '">' + h(n.type === 'guide' ? 'Guide' : n.category) + '</span><span class="meta">' + h(niceDate(n.date)) + '</span><b>' + h(n.title) + '</b><span class="s">' + h(clip(n.summary, 170)) + '</span></a>';
}
function orgLd(site) { return { '@type': 'Organization', name: 'PPTFMGEHUB', url: site }; }
function crumbLd(site, trail) {
  return { '@context': 'https://schema.org', '@type': 'BreadcrumbList', itemListElement: trail.map((t, i) => ({ '@type': 'ListItem', position: i + 1, name: t[0], item: site + t[1] })) };
}

async function newsListPage(env, url) {
  const site = siteOf(env, url);
  const cat = url.searchParams.get('c') || '';
  const all = await allPublished(env);
  const list = all.filter(n => n.section === 'news' && (!cat || n.category === cat));
  const pinned = list.filter(n => n.pinned && !cat), rest = list.filter(n => !(n.pinned && !cat));
  const chips = '<div class="chips"><a href="/news"' + (!cat ? ' class="on"' : '') + '>All</a>' +
    NEWS_CATEGORIES.map(c => '<a href="/news?c=' + encodeURIComponent(c) + '"' + (cat === c ? ' class="on"' : '') + '>' + h(c) + '</a>').join('') + '</div>';
  const body = '<div class="crumbs"><a href="/">Home</a> › News</div><h1>FMGE news</h1>' +
    '<p class="lead">Government and exam notices, seat matrix and other FMGE updates, summarised from official sources.</p>' +
    '<p class="meta">Looking for counselling dates and rounds? See <a href="/counselling">Counselling</a>.</p>' + chips +
    (list.length ? pinned.concat(rest).map(itemCard).join('') : '<p>No updates here yet. Check back soon.</p>') + ctaBox();
  return htmlResponse(shell(site, {
    title: 'FMGE news and exam updates | PPTFMGEHUB',
    desc: 'Latest FMGE news: government and NBEMS notices, exam updates and seat matrix, with links to the official sources.',
    path: '/news', noindex: !!cat, body,
    ld: [crumbLd(site, [['Home', '/'], ['News', '/news']])]
  }));
}

async function articlePage(env, url, slug) {
  const site = siteOf(env, url);
  const rows = await fsNews(env, [fsEq('slug', slug), fsEq('published', true)]);
  const n = rows[0];
  if (!n) return notFoundPage(site);
  if (n.section !== 'news') return Response.redirect(site + pathOf(n), 301);
  const all = await allPublished(env);
  const related = all.filter(x => x.id !== n.id && x.section === 'news' && x.category === n.category).slice(0, 4);
  const path = '/news/' + n.slug;
  const updated = n.updatedAt ? n.updatedAt.slice(0, 10) : n.date;
  const body = '<div class="crumbs"><a href="/">Home</a> › <a href="/news">News</a> › ' + h(clip(n.title, 50)) + '</div>' +
    '<span class="pill' + (n.type === 'guide' ? ' g' : '') + '">' + h(n.type === 'guide' ? 'Guide' : n.category) + '</span>' +
    '<span class="meta">' + (n.date ? 'Date: ' + h(niceDate(n.date)) : '') + (updated && updated !== n.date ? ' · Last updated: ' + h(niceDate(updated)) : '') + '</span>' +
    '<h1>' + h(n.title) + '</h1><p class="lead">' + h(n.summary) + '</p><div class="body">' + renderBody(n.body) + '</div>' +
    (/^https?:\/\//.test(n.sourceUrl) ? '<div class="src"><b>Official source:</b> <a href="' + h(n.sourceUrl) + '" target="_blank" rel="noopener">' + h(n.sourceName || n.sourceUrl) + '</a><br><span class="meta">Always confirm on the official website.</span></div>' : '') +
    ctaBox() + (related.length ? '<h2>More ' + h(n.category) + ' news</h2>' + related.map(itemCard).join('') : '');
  return htmlResponse(shell(site, {
    title: clip(n.title, 60) + ' | PPTFMGEHUB', desc: clip(n.summary || n.title, 160), path, ogType: 'article', body,
    ld: [{ '@context': 'https://schema.org', '@type': n.type === 'guide' ? 'Article' : 'NewsArticle', headline: clip(n.title, 110), description: clip(n.summary, 200),
      datePublished: n.date || undefined, dateModified: updated || n.date || undefined, mainEntityOfPage: site + path, author: orgLd(site), publisher: orgLd(site) },
      crumbLd(site, [['Home', '/'], ['News', '/news'], [clip(n.title, 60), path]])]
  }));
}

// ---------- Terms, Privacy and Refund pages ----------
const POLICY_UPDATED = '3 October 2026';
const POLICY_CONTACT = '<p><b>Contact:</b> <a href="mailto:neetpghub111@gmail.com">neetpghub111@gmail.com</a></p>';
const POLICIES = {
  '/terms': {
    title: 'Terms of Use',
    desc: 'Terms of use for PPTFMGEHUB Premium: membership, payment, copyright of study resources and acceptable use.',
    body: `<p class="meta">Last updated: ${POLICY_UPDATED}</p>
<p class="lead">These terms apply when you sign in to, buy or use PPTFMGEHUB Premium ("the website", "we", "us"). By signing in or paying, you agree to them. If you do not agree, please do not use the website.</p>
<h2>1. What we provide</h2>
<p>PPTFMGEHUB is an online study resource for FMGE preparation: notes, PDFs, flashcards, tests, question practice, and study and exam updates. We are an independent educational resource. We are not part of, and not endorsed by, NBEMS, NMC, MCC, AIIMS or any government body.</p>
<h2>2. Your account</h2>
<ul><li>You sign in with your Google account. You are responsible for everything done through your account.</li>
<li>An account is for <b>one person</b>. Do not share your login with anyone.</li>
<li>To protect the content, each account can use a limited number of registered devices (two by default). If you are signed in on more devices, new ones are blocked until you contact us.</li></ul>
<h2>3. Membership and payment</h2>
<ul><li>Membership is bought by UPI payment for the price and period shown on the website when you pay.</li>
<li>After you pay, you submit the UPI transaction ID (UTR). We check it and activate your access. This is done by a person, so it can take some time.</li>
<li>Access lasts for the period shown on your membership. Renewals are offered on the website, and the price and period shown at that time apply.</li>
<li>Please read the <a href="/refund">Refund Policy</a> before paying.</li></ul>
<h2>4. Copyright and ownership of the resources</h2>
<p>All study material on the website is protected by copyright. This includes notes, PDFs, flashcards and their pictures, tests, questions, answers and explanations, study tips, designs, the website itself, and the PPTFMGEHUB name and logo. These belong to PPTFMGEHUB and its creator, or are used with permission. All rights are reserved.</p>
<p>While your membership is active, we give you a limited, personal, non-exclusive and non-transferable licence to view and use the resources for your <b>own exam preparation only</b>.</p>
<p>You must <b>not</b>:</p>
<ul><li>copy, download, photograph, screenshot, screen-record or print the resources to share them with anyone;</li>
<li>send, post or upload them to Telegram, WhatsApp, Google Drive, YouTube, Instagram, any website, app or group, free or paid;</li>
<li>sell, rent, lend, resell or give them away, in full or in part, or use them in any coaching, course, group or business;</li>
<li>share your login, or use automated tools to copy or collect the content;</li>
<li>remove, hide or change any watermark, email mark or notice on the content.</li></ul>
<p>Resources may carry a mark with your email address so that a leaked copy can be traced to the account it came from. If you break these rules, we may close your account at once <b>without any refund</b>, and we may take legal action under the Copyright Act, 1957, the Information Technology Act, 2000 and other applicable laws.</p>
<p>If you believe something on the website copies your own work, please contact us with details and we will look into it quickly.</p>
<h2>5. Using the website properly</h2>
<ul><li>Do not try to break, bypass or overload the website, its payments, device limit or security.</li>
<li>Do not submit false payment details or UTRs.</li>
<li>Be respectful in the Telegram groups. We may remove anyone who spams or abuses others.</li></ul>
<h2>6. No guarantee of results</h2>
<p>We work to keep the content correct and useful, but we do not promise any rank, score, selection or result. Exam rules and dates change, and our write-ups are summaries. Always confirm them on the official website before acting. If you find a mistake, use the "Report a mistake" button and we will fix it.</p>
<h2>7. Telegram channels</h2>
<p>Premium members may ask for invite links to our Telegram channels and group. Links are for one person and expire. Telegram's own terms apply there, and the copyright rules above apply to everything posted in them.</p>
<h2>8. Stopping or suspending access</h2>
<p>We may suspend or end access if these terms are broken, if a payment is found to be false or reversed, or if the account is shared. We may also change, pause or improve parts of the website. We will try to give notice of major changes.</p>
<h2>9. Limit of our responsibility</h2>
<p>The website is provided "as it is". To the extent allowed by law, we are not responsible for losses from interruptions, errors, exam outcomes or things outside our control, and our total responsibility for any claim is limited to the amount you paid for your membership.</p>
<h2>10. Changes to these terms</h2>
<p>We may update these terms. The date at the top shows the latest version. If you keep using the website after a change, you accept the new terms.</p>
<h2>11. Law and place of disputes</h2>
<p>These terms follow the laws of India. Any dispute is subject to the courts at Rajkot, Gujarat, India.</p>
<h2>12. Contact</h2>` + POLICY_CONTACT
  },
  '/privacy': {
    title: 'Privacy Policy',
    desc: 'How PPTFMGEHUB collects, uses and protects your information: Google sign-in, payments, study activity and Telegram.',
    body: `<p class="meta">Last updated: ${POLICY_UPDATED}</p>
<p class="lead">This policy explains what information PPTFMGEHUB collects when you use the website, why, and what you can ask us to do with it. We keep it to what is needed to run your membership.</p>
<h2>1. What we collect</h2>
<ul><li><b>Sign-in details:</b> your name and email address, from your Google account. We never see your Google password.</li>
<li><b>Payment details:</b> the UPI transaction ID (UTR) you submit, the amount, and the time. We do not receive or store your card or bank account details.</li>
<li><b>Membership details:</b> your start and end dates and notes we add when we approve you.</li>
<li><b>Device details:</b> a random device ID and a short device label (for example "Chrome on Android") so we can enforce the device limit.</li>
<li><b>Study activity:</b> your test attempts and scores, answers, mistake notebook, flashcard progress, the files and tests you open, and where you stopped reading. This powers "My progress" and "Continue where you left off".</li>
<li><b>Reports and messages:</b> mistake reports you send, and messages you send us on Telegram or WhatsApp.</li>
<li><b>Technical data:</b> basic request information such as IP address and browser type, handled by our hosting provider for security and to keep the website running.</li></ul>
<h2>2. How we use it</h2>
<ul><li>To sign you in, check your payment and activate and renew your membership.</li>
<li>To show your progress and save your work across your devices.</li>
<li>To protect the content from sharing, and to trace leaks. Files carry a mark with your email.</li>
<li>To fix mistakes, answer your messages, and improve the website, for example by seeing which files are opened most.</li>
<li>To send you the Telegram invite links you ask for, and to alert us about new payments and problems.</li></ul>
<h2>3. Who handles your data</h2>
<p>We do not sell your personal information and we show no ads. We use these services to run the website, and your data is processed by them under their own terms:</p>
<ul><li><b>Google (Firebase):</b> sign-in and the database that stores your account, progress and payments.</li>
<li><b>Cloudflare:</b> hosting, security and private storage of the study files.</li>
<li><b>Telegram:</b> alerts to us about payments and problems, and the optional member channels.</li>
<li><b>GitHub:</b> where the website's code is kept. It does not hold student data.</li></ul>
<p>Your data may be stored on servers outside India. We may also share information if the law requires it.</p>
<h2>4. Cookies and local storage</h2>
<p>We do not use advertising or tracking cookies. The website stores small items on your device, such as your device ID, your test in progress, your notebook and where you stopped reading, so the website works smoothly. Clearing your browser data removes them.</p>
<h2>5. How long we keep it</h2>
<p>We keep your account, payment and progress records while your membership is active and for a reasonable time afterwards, for accounts, disputes and the law. You can ask us to delete your data (see below).</p>
<h2>6. Your choices</h2>
<ul><li>You can ask us to show, correct or delete the personal information we hold about you.</li>
<li>You can stop using the website at any time and clear the data stored on your device.</li>
<li>Deleting your data may end your access, and payments already made are covered by the <a href="/refund">Refund Policy</a>.</li></ul>
<h2>7. Security</h2>
<p>Files are kept private and are only given to signed-in members with active access. Access to the database is limited by rules, and each student can see only their own progress. No online service is completely secure, so please keep your Google account safe.</p>
<h2>8. Children</h2>
<p>The website is made for medical graduates preparing for postgraduate entrance exams. It is not meant for anyone under 18.</p>
<h2>9. Changes</h2>
<p>We may update this policy. The date at the top shows the latest version.</p>
<h2>10. Contact</h2>` + POLICY_CONTACT
  },
  '/refund': {
    title: 'Refund Policy',
    desc: 'Refund policy for PPTFMGEHUB Premium: when a refund is given, how to ask for one and how long it takes.',
    body: `<p class="meta">Last updated: ${POLICY_UPDATED}</p>
<p class="lead">PPTFMGEHUB Premium is digital study material that you can use as soon as your access is activated. Please read this before you pay.</p>
<h2>1. General rule</h2>
<p>Because the content is delivered digitally and you can view it right away, <b>we do not give refunds once your access has been activated</b>, and we do not refund for reasons such as a change of mind, not having time to study, or a change in your exam plans.</p>
<h2>2. When we do refund</h2>
<ul><li><b>Duplicate payment:</b> you paid more than once for the same membership. We refund the extra payment.</li>
<li><b>Payment taken but no access:</b> money left your account, but your access was not activated within 48 hours of you submitting the payment, and we cannot sort it out.</li>
<li><b>Technical problem on our side:</b> you cannot use the website because of a fault that we could not fix within 7 days of you telling us.</li>
<li><b>Wrong amount or wrong account:</b> you paid the wrong amount by mistake. We refund the difference or the payment, as is correct.</li></ul>
<h2>3. When we do not refund</h2>
<ul><li>If your account is closed because the copyright or use rules in the <a href="/terms">Terms of Use</a> were broken, for example sharing the login or the content.</li>
<li>If the payment details you submitted were false.</li>
<li>For renewals after the membership period has started.</li></ul>
<h2>4. How to ask</h2>
<p>Message us within <b>7 days</b> of the payment. Please send the email you signed in with, the UTR, the date and amount, and a screenshot of the payment. We reply as soon as we can.</p>
<h2>5. How long it takes</h2>
<p>Approved refunds are sent back by UPI to the account that paid, usually within 7 working days. Your bank may take a little longer to show it.</p>
<h2>6. Questions</h2>` + POLICY_CONTACT
  }
};
async function policyPage(env, url, path) {
  const site = siteOf(env, url), p = POLICIES[path];
  const body = '<div class="crumbs"><a href="/">Home</a> › ' + h(p.title) + '</div><h1>' + h(p.title) + '</h1><div class="body">' + p.body + '</div>';
  return htmlResponse(shell(site, { title: p.title + ' | PPTFMGEHUB', desc: p.desc, path, body, ld: [crumbLd(site, [['Home', '/'], [p.title, path]])] }));
}

// ---------- Study tips (the blog) ----------
function tipNotFound(site) {
  return htmlResponse(shell(site, { title: 'Page not found | PPTFMGEHUB', desc: 'This page was not found.', path: '/study-tips', noindex: true,
    body: '<h1>Page not found</h1><p class="lead">That study tip does not exist or is no longer published.</p><p><a href="/study-tips">See all study tips</a></p>' }), 404);
}
function tipsCta() {
  return '<div class="cta"><b>Turn tips into marks.</b><p>Try 10 free questions, then practise by subject with instant answers.</p><div class="cta-row"><a class="btn" href="/#sampleSec">Try the free sample</a><a class="btn" href="/#join">Go Premium</a></div></div>';
}
const allTips = (env) => allPublished(env).then(list => list.filter(n => n.section === 'tips'));

async function tipsListPage(env, url) {
  const site = siteOf(env, url);
  const cat = url.searchParams.get('c') || '';
  const all = await allTips(env);
  const list = all.filter(n => !cat || n.category === cat);
  const pinned = list.filter(n => n.pinned && !cat), rest = list.filter(n => !(n.pinned && !cat));
  const chips = '<div class="chips"><a href="/study-tips"' + (!cat ? ' class="on"' : '') + '>All</a>' +
    TIP_CATEGORIES.map(c => '<a href="/study-tips?c=' + encodeURIComponent(c) + '"' + (cat === c ? ' class="on"' : '') + '>' + h(c) + '</a>').join('') + '</div>';
  const body = '<div class="crumbs"><a href="/">Home</a> › Study tips</div><h1>FMGE study tips</h1>' +
    '<p class="lead">Simple, practical advice on planning, revision, mock tests and staying consistent.</p>' + chips +
    (list.length ? pinned.concat(rest).map(itemCard).join('') : '<p>No study tips here yet. Check back soon.</p>') + tipsCta();
  return htmlResponse(shell(site, {
    title: 'FMGE study tips: revision, mock tests, planning | PPTFMGEHUB',
    desc: 'Practical FMGE study tips: how to plan revision, use mock tests, remember more and stay consistent through a long preparation.',
    path: '/study-tips', noindex: !!cat, body,
    ld: [crumbLd(site, [['Home', '/'], ['Study tips', '/study-tips']])]
  }));
}

async function tipPage(env, url, slug) {
  const site = siteOf(env, url);
  const rows = await fsNews(env, [fsEq('slug', slug), fsEq('published', true)]);
  const n = rows[0];
  if (!n || n.section !== 'tips') return tipNotFound(site);
  const all = await allTips(env);
  const same = all.filter(x => x.id !== n.id && x.category === n.category);
  const related = same.concat(all.filter(x => x.id !== n.id && x.category !== n.category)).slice(0, 4);
  const path = '/study-tips/' + n.slug;
  const updated = n.updatedAt ? n.updatedAt.slice(0, 10) : n.date;
  const body = '<div class="crumbs"><a href="/">Home</a> › <a href="/study-tips">Study tips</a> › ' + h(clip(n.title, 50)) + '</div>' +
    '<span class="pill t">' + h(n.category) + '</span>' +
    '<span class="meta">' + (n.date ? h(niceDate(n.date)) : '') + (updated && updated !== n.date ? ' · Updated: ' + h(niceDate(updated)) : '') + '</span>' +
    '<h1>' + h(n.title) + '</h1><p class="lead">' + h(n.summary) + '</p><div class="body">' + renderBody(n.body) + '</div>' +
    (/^https?:\/\//.test(n.sourceUrl) ? '<div class="src"><b>Source:</b> <a href="' + h(n.sourceUrl) + '" target="_blank" rel="noopener">' + h(n.sourceName || n.sourceUrl) + '</a></div>' : '') +
    tipsCta() + (related.length ? '<h2>More study tips</h2>' + related.map(itemCard).join('') : '');
  return htmlResponse(shell(site, {
    title: clip(n.title, 60) + ' | PPTFMGEHUB', desc: clip(n.summary || n.title, 160), path, ogType: 'article', body,
    ld: [{ '@context': 'https://schema.org', '@type': 'Article', headline: clip(n.title, 110), description: clip(n.summary, 200),
      datePublished: n.date || undefined, dateModified: updated || n.date || undefined, mainEntityOfPage: site + path, author: orgLd(site), publisher: orgLd(site) },
      crumbLd(site, [['Home', '/'], ['Study tips', '/study-tips'], [clip(n.title, 60), path]])]
  }));
}
async function tipsLatestJson(env, url) {
  const n = Math.max(1, Math.min(10, parseInt(url.searchParams.get('limit') || '3', 10) || 3));
  const all = (await allTips(env)).slice(0, n);
  return new Response(JSON.stringify({ items: all.map(x => ({ title: x.title, slug: x.slug, category: x.category, date: x.date })) }), { status: 200, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=60' } });
}

async function counsellingPage(env, url) {
  const site = siteOf(env, url);
  const cat = url.searchParams.get('c') || '';
  const all = await allPublished(env);
  const guide = all.find(n => n.slug === 'counselling' && n.section === 'counselling');
  const items = all.filter(n => n.section === 'counselling' && n.slug !== 'counselling' && (!cat || n.category === cat));
  const pinned = items.filter(n => n.pinned && !cat), rest = items.filter(n => !(n.pinned && !cat));
  const updated = guide && guide.updatedAt ? guide.updatedAt.slice(0, 10) : '';
  const chips = '<div class="chips"><a href="/counselling#updates"' + (!cat ? ' class="on"' : '') + '>All</a>' +
    COUNSELLING_CATEGORIES.map(c => '<a href="/counselling?c=' + encodeURIComponent(c) + '#updates"' + (cat === c ? ' class="on"' : '') + '>' + h(c) + '</a>').join('') + '</div>';
  const body = '<div class="crumbs"><a href="/">Home</a> › Counselling</div>' +
    '<h1>' + h(guide ? guide.title : 'FMGE counselling: rounds, seat matrix and updates') + '</h1>' +
    (guide ? '<p class="meta">' + (updated ? 'Last updated: ' + h(niceDate(updated)) : '') + '</p><p class="lead">' + h(guide.summary) + '</p><div class="body">' + renderBody(guide.body) + '</div>' +
      (/^https?:\/\//.test(guide.sourceUrl) ? '<div class="src"><b>Official source:</b> <a href="' + h(guide.sourceUrl) + '" target="_blank" rel="noopener">' + h(guide.sourceName || guide.sourceUrl) + '</a></div>' : '')
      : '<p class="lead">Counselling dates, rounds and seat matrix updates are listed below as soon as they are published.</p>') +
    '<h2 id="updates">Counselling updates</h2>' + chips +
    (items.length ? pinned.concat(rest).slice(0, 60).map(itemCard).join('') : '<p>No counselling updates here yet. Check back soon.</p>') +
    '<p><a href="/news">Government and exam news →</a></p>' + ctaBox();
  return htmlResponse(shell(site, {
    title: clip(guide ? guide.title : 'FMGE counselling: rounds, seat matrix, updates', 60) + ' | PPTFMGEHUB',
    desc: clip(guide && guide.summary ? guide.summary : 'FMGE counselling guide: central (MCC) and state counselling rounds, seat matrix, documents and the latest updates with official links.', 160),
    path: '/counselling', noindex: !!cat, body, ld: [crumbLd(site, [['Home', '/'], ['Counselling', '/counselling']])]
  }));
}

function counsellingNotFound(site) {
  return htmlResponse(shell(site, { title: 'Page not found | PPTFMGEHUB', desc: 'This page was not found.', path: '/counselling', noindex: true,
    body: '<h1>Page not found</h1><p class="lead">That counselling update does not exist or is no longer published.</p><p><a href="/counselling">See all counselling updates</a></p>' }), 404);
}
async function counsellingItemPage(env, url, slug) {
  const site = siteOf(env, url);
  const rows = await fsNews(env, [fsEq('slug', slug), fsEq('published', true)]);
  const n = rows[0];
  if (!n) return counsellingNotFound(site);
  if (n.section !== 'counselling') return Response.redirect(site + pathOf(n), 301);
  if (n.slug === 'counselling') return Response.redirect(site + '/counselling', 301);
  const all = await allPublished(env);
  const related = all.filter(x => x.id !== n.id && x.section === 'counselling' && x.slug !== 'counselling' && x.category === n.category).slice(0, 4);
  const path = '/counselling/' + n.slug;
  const updated = n.updatedAt ? n.updatedAt.slice(0, 10) : n.date;
  const body = '<div class="crumbs"><a href="/">Home</a> › <a href="/counselling">Counselling</a> › ' + h(clip(n.title, 50)) + '</div>' +
    '<span class="pill' + (n.type === 'guide' ? ' g' : '') + '">' + h(n.type === 'guide' ? 'Guide' : n.category) + '</span>' +
    '<span class="meta">' + (n.date ? 'Date: ' + h(niceDate(n.date)) : '') + (updated && updated !== n.date ? ' · Last updated: ' + h(niceDate(updated)) : '') + '</span>' +
    '<h1>' + h(n.title) + '</h1><p class="lead">' + h(n.summary) + '</p><div class="body">' + renderBody(n.body) + '</div>' +
    (/^https?:\/\//.test(n.sourceUrl) ? '<div class="src"><b>Official source:</b> <a href="' + h(n.sourceUrl) + '" target="_blank" rel="noopener">' + h(n.sourceName || n.sourceUrl) + '</a><br><span class="meta">Always confirm on the official website.</span></div>' : '') +
    ctaBox() + (related.length ? '<h2>More ' + h(n.category) + ' updates</h2>' + related.map(itemCard).join('') : '<p><a href="/counselling">All counselling updates →</a></p>');
  return htmlResponse(shell(site, {
    title: clip(n.title, 60) + ' | PPTFMGEHUB', desc: clip(n.summary || n.title, 160), path, ogType: 'article', body,
    ld: [{ '@context': 'https://schema.org', '@type': n.type === 'guide' ? 'Article' : 'NewsArticle', headline: clip(n.title, 110), description: clip(n.summary, 200),
      datePublished: n.date || undefined, dateModified: updated || n.date || undefined, mainEntityOfPage: site + path, author: orgLd(site), publisher: orgLd(site) },
      crumbLd(site, [['Home', '/'], ['Counselling', '/counselling'], [clip(n.title, 60), path]])]
  }));
}

async function sitemapXml(env, url) {
  const site = siteOf(env, url);
  const everything = await allPublished(env);
  const news = everything.filter(n => n.section === 'news');
  const coun = everything.filter(n => n.section === 'counselling' && n.slug !== 'counselling');
  const tips = everything.filter(n => n.section === 'tips');
  const guide = everything.find(n => n.slug === 'counselling' && n.section === 'counselling');
  const last = (l) => (l.length ? (l[0].updatedAt || '').slice(0, 10) : '');
  const rows = site.soon
    ? [{ loc: '/study-tips', mod: last(tips) }]
    : [{ loc: '/', mod: '' }, { loc: '/terms', mod: '' }, { loc: '/privacy', mod: '' }, { loc: '/refund', mod: '' }, { loc: '/study-tips', mod: last(tips) }];
  if (!site.soon) { rows.push({ loc: '/calculators', mod: '' }); CALCS.forEach(c => rows.push({ loc: '/calculators/' + c.slug, mod: '' })); }
  if (!site.soon) { rows.push({ loc: '/sign', mod: '' }); signRows().forEach(x => rows.push({ loc: '/sign/' + x.slug, mod: '' })); }
  tips.forEach(n => rows.push({ loc: '/study-tips/' + n.slug, mod: (n.updatedAt || n.date || '').slice(0, 10) }));
  if (everything.some(n => n.section === 'drops')) rows.push({ loc: '/drops', mod: (everything.filter(n => n.section === 'drops')[0].updatedAt || '').slice(0, 10) });
  everything.filter(n => n.section === 'drops').forEach(n => rows.push({ loc: '/drops/' + n.slug, mod: (n.updatedAt || n.date || '').slice(0, 10) }));
  const xml = '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' +
    rows.map(r => '<url><loc>' + h(site + r.loc) + '</loc>' + (r.mod ? '<lastmod>' + h(r.mod) + '</lastmod>' : '') + '</url>').join('\n') + '\n</urlset>';
  return new Response(xml, { status: 200, headers: { 'Content-Type': 'application/xml; charset=utf-8' } });
}
function robotsTxt(env, url) {
  const site = siteOf(env, url);
  return new Response('User-agent: *\nAllow: /\nDisallow: /admin.html\nDisallow: /api/\n\nSitemap: ' + site + '/sitemap.xml\n', { status: 200, headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'public, max-age=3600' } });
}
async function latestJson(env, url) {
  const n = Math.max(1, Math.min(10, parseInt(url.searchParams.get('limit') || '3', 10) || 3));
  const all = (await allPublished(env)).filter(x => x.section === 'news').slice(0, n);
  return new Response(JSON.stringify({ items: all.map(x => ({ title: x.title, slug: x.slug, category: x.category, date: x.date })) }), { status: 200, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=60' } });
}

// ---------- Quick calculators (free, no sign-in, runs in the browser) ----------
const CALC_DISCLAIMER = 'For exam practice and learning only. Not for clinical decisions. Always follow your hospital protocol and the treating team.';
const CALCS = [
  { slug: 'curb-65-calculator', name: 'CURB-65', type: 'check', unit: 'points',
    title: 'CURB-65 Calculator: Pneumonia Severity Score', short: 'CURB-65 pneumonia severity score',
    desc: 'Free CURB-65 calculator for community-acquired pneumonia. Tick Confusion, Urea, Respiratory rate, Blood pressure and Age 65 to get the score and the usual disposition.',
    lead: 'Tick every item that applies to the patient. The score and what it usually means appear below.',
    fields: [
      { l: 'Confusion', s: 'New disorientation to person, place or time', v: 1 },
      { l: 'Urea raised', s: 'Urea > 7 mmol/L (BUN > 19 mg/dL)', v: 1 },
      { l: 'Respiratory rate 30 or more', s: 'Breaths per minute', v: 1 },
      { l: 'Low blood pressure', s: 'Systolic < 90 or diastolic 60 or less mmHg', v: 1 },
      { l: 'Age 65 or more', s: 'Years', v: 1 }],
    what: ['CURB-65 is a 5-point score used to judge how serious community-acquired pneumonia (CAP) is. Each item that is present adds 1 point: Confusion, Urea, Respiratory rate, Blood pressure and age 65 or more.',
      'Score 0 to 1: low risk, usually outpatient treatment. Score 2: short inpatient stay or closely supervised treatment. Score 3 or more: severe pneumonia, consider ICU.'],
    pearl: 'FMGE often asks the score cut-offs and the five items. Remember C-U-R-B-65 and that 3 or more is severe.',
    faq: [['What does CURB-65 stand for?', 'Confusion, Urea, Respiratory rate, Blood pressure, and age 65 or more.'],
      ['What is a high CURB-65 score?', 'A score of 3 or more is severe pneumonia, and ICU care should be considered.']] },
  { slug: 'wells-score-pulmonary-embolism-calculator', name: 'Wells score (PE)', type: 'check', unit: 'points',
    title: 'Wells Score Calculator for Pulmonary Embolism (PE)', short: 'Wells criteria for pulmonary embolism',
    desc: 'Free Wells score calculator for pulmonary embolism. Tick the criteria to get the score, PE likely or unlikely, and the usual next test.',
    lead: 'Tick every criterion that applies. The score and the usual next step appear below.',
    fields: [
      { l: 'Clinical signs of DVT', s: 'Leg swelling and pain on palpation of deep veins', v: 3 },
      { l: 'PE is the most likely diagnosis', s: 'An alternative diagnosis is less likely than PE', v: 3 },
      { l: 'Heart rate above 100', s: 'Beats per minute', v: 1.5 },
      { l: 'Immobilisation or recent surgery', s: 'Bed rest 3 days or more, or surgery in the past 4 weeks', v: 1.5 },
      { l: 'Previous DVT or PE', s: 'Earlier confirmed event', v: 1.5 },
      { l: 'Haemoptysis', s: 'Coughing up blood', v: 1 },
      { l: 'Malignancy', s: 'On treatment, treated in the last 6 months, or palliative', v: 1 }],
    what: ['The Wells score estimates how likely a pulmonary embolism (PE) is before any test is done. Seven criteria add up to a score of up to 12.5.',
      'Two-tier use: a score above 4 means PE likely, so go to CT pulmonary angiography (CTPA), the investigation of choice. A score of 4 or less means PE unlikely, and a D-dimer is the usual next step.',
      'Three-tier use: below 2 is low probability, 2 to 6 is moderate, and above 6 is high.'],
    pearl: 'Remember that the PE-likely cut-off is above 4. The classic S1Q3T3 ECG is insensitive, and sinus tachycardia is the most common ECG finding in PE.',
    faq: [['What Wells score means PE is likely?', 'Above 4 on the two-tier Wells score means PE likely, and CTPA is the usual next test.'],
      ['What is the maximum Wells score for PE?', 'The maximum is 12.5 points.']] },
  { slug: 'glasgow-coma-scale-calculator', name: 'Glasgow Coma Scale', type: 'radio', unit: '',
    title: 'Glasgow Coma Scale (GCS) Calculator', short: 'Glasgow Coma Scale score',
    desc: 'Free Glasgow Coma Scale calculator. Choose the best Eye, Verbal and Motor response to get the GCS total from 3 to 15 and its severity group.',
    lead: 'Choose the best response in each of the three groups. The total appears below.',
    groups: [
      { l: 'Eye opening (E)', n: 'e', o: [['Spontaneous', 4], ['To voice', 3], ['To pain', 2], ['None', 1]] },
      { l: 'Verbal response (V)', n: 'v', o: [['Oriented', 5], ['Confused', 4], ['Inappropriate words', 3], ['Incomprehensible sounds', 2], ['None', 1]] },
      { l: 'Motor response (M)', n: 'm', o: [['Obeys commands', 6], ['Localises pain', 5], ['Withdraws from pain', 4], ['Abnormal flexion (decorticate)', 3], ['Extension (decerebrate)', 2], ['None', 1]] }],
    what: ['The Glasgow Coma Scale (GCS) measures level of consciousness using three responses: Eye opening (1 to 4), Verbal (1 to 5) and Motor (1 to 6). The total runs from 3 to 15.',
      'Usual groups: 13 to 15 mild, 9 to 12 moderate, and 8 or less severe (coma). A GCS of 8 or less is the classic point to think about securing the airway.',
      'Write the score as its parts, for example E3 V4 M5 = 12. The motor score is the best response, and it is the strongest predictor of outcome.'],
    pearl: 'Lowest possible GCS is 3, not 0. Use the best motor response, and note the parts as well as the total.',
    faq: [['What is the lowest GCS score?', 'The lowest possible score is 3, with E1 V1 M1.'],
      ['What GCS is severe head injury?', 'A GCS of 8 or less is usually called severe.']] },
  { slug: 'apgar-score-calculator', name: 'Apgar score', type: 'radio', unit: '',
    title: 'Apgar Score Calculator for Newborns', short: 'Apgar score for the newborn',
    desc: 'Free Apgar score calculator. Score Appearance, Pulse, Grimace, Activity and Respiration to get the total out of 10 and what it usually means.',
    lead: 'Choose one option in each of the five groups. The total out of 10 appears below.',
    groups: [
      { l: 'Appearance (colour)', n: 'a', o: [['Blue or pale all over', 0], ['Body pink, hands and feet blue', 1], ['Pink all over', 2]] },
      { l: 'Pulse (heart rate)', n: 'p', o: [['Absent', 0], ['Below 100 per minute', 1], ['100 or more per minute', 2]] },
      { l: 'Grimace (reflex response)', n: 'g', o: [['No response', 0], ['Grimace or weak response', 1], ['Cry, cough or sneeze', 2]] },
      { l: 'Activity (muscle tone)', n: 'c', o: [['Limp', 0], ['Some flexion of limbs', 1], ['Active movement', 2]] },
      { l: 'Respiration (breathing)', n: 'r', o: [['Absent', 0], ['Weak or irregular', 1], ['Good, strong cry', 2]] }],
    what: ['The Apgar score is a quick check of a newborn. It is scored at 1 minute and again at 5 minutes. Each of the five signs gets 0, 1 or 2 points. APGAR stands for Appearance, Pulse, Grimace, Activity and Respiration.',
      'Usual groups: 7 to 10 reassuring, 4 to 6 moderately low (the baby may need help), and 0 to 3 very low (needs immediate resuscitation).',
      'The score should not delay resuscitation. Start resuscitation when needed, without waiting for the 1-minute score.'],
    pearl: 'Know the five signs in the APGAR order and the groups 7 to 10, 4 to 6 and 0 to 3. Heart rate and respiration are the signs that guide resuscitation first.',
    faq: [['What does APGAR stand for?', 'Appearance, Pulse, Grimace, Activity and Respiration.'],
      ['When is the Apgar score taken?', 'At 1 minute and 5 minutes after birth.']] }
  ,{ slug: 'child-pugh-score-calculator', name: 'Child-Pugh score', type: 'radio', unit: '',
    title: 'Child-Pugh Score Calculator for Cirrhosis', short: 'Child-Pugh class A, B or C',
    desc: 'Free Child-Pugh score calculator. Choose bilirubin, albumin, INR, ascites and encephalopathy to get the score and class A, B or C.',
    lead: 'Choose one option in each of the five groups. The score and class appear below.',
    groups: [
      { l: 'Bilirubin (mg/dL)', n: 'b', o: [['Below 2', 1], ['2 to 3', 2], ['Above 3', 3]] },
      { l: 'Albumin (g/dL)', n: 'a', o: [['Above 3.5', 1], ['2.8 to 3.5', 2], ['Below 2.8', 3]] },
      { l: 'INR', n: 'i', o: [['Below 1.7', 1], ['1.7 to 2.3', 2], ['Above 2.3', 3]] },
      { l: 'Ascites', n: 's', o: [['None', 1], ['Mild, or controlled with diuretics', 2], ['Moderate to severe, or refractory', 3]] },
      { l: 'Hepatic encephalopathy', n: 'e', o: [['None', 1], ['Grade 1 to 2, or controlled with drugs', 2], ['Grade 3 to 4, or refractory', 3]] }],
    what: ['The Child-Pugh score grades the severity of cirrhosis using five items: bilirubin, albumin, INR (or prothrombin time), ascites and encephalopathy. Each item scores 1 to 3, so the total runs from 5 to 15.',
      'Class A is 5 to 6 (well compensated), class B is 7 to 9 (significant functional compromise) and class C is 10 to 15 (decompensated, poor outcome).',
      'It is used to judge surgical risk in a cirrhotic patient and to guide transplant referral.'],
    pearl: 'Remember the cut-offs 5 to 6, 7 to 9 and 10 to 15, and the five items: bilirubin, albumin, INR, ascites, encephalopathy. Child-Pugh class C is a high-risk patient for elective surgery.',
    faq: [['What is the Child-Pugh score used for?', 'It grades the severity of cirrhosis and helps judge surgical risk and prognosis.'],
      ['Which Child-Pugh score is class C?', 'A total of 10 to 15 points is class C.']] }
  ,{ slug: 'alvarado-score-calculator', name: 'Alvarado score', type: 'check', unit: 'points',
    title: 'Alvarado Score Calculator for Appendicitis', short: 'Alvarado (MANTRELS) score for appendicitis',
    desc: 'Free Alvarado score calculator for acute appendicitis. Tick the MANTRELS features to get the score out of 10 and what it usually means.',
    lead: 'Tick every feature that is present. The score and the usual next step appear below.',
    fields: [
      { l: 'Migration of pain to the right iliac fossa', s: 'Pain starts around the umbilicus and moves', v: 1 },
      { l: 'Anorexia', s: 'Loss of appetite', v: 1 },
      { l: 'Nausea or vomiting', s: 'Either one', v: 1 },
      { l: 'Tenderness in the right iliac fossa', s: 'Counts 2 points', v: 2 },
      { l: 'Rebound tenderness', s: 'Pain on release of pressure', v: 1 },
      { l: 'Elevated temperature', s: 'Above 37.3 °C (99.1 °F)', v: 1 },
      { l: 'Leucocytosis', s: 'White cell count above 10,000 per µL (counts 2 points)', v: 2 },
      { l: 'Shift to the left', s: 'Neutrophils above 75%', v: 1 }],
    what: ['The Alvarado score (MANTRELS) estimates the probability of acute appendicitis from eight features. Two items count 2 points (tenderness in the right iliac fossa and leucocytosis) and six count 1 point, so the maximum is 10.',
      'Usual groups: 1 to 4 appendicitis unlikely, 5 to 6 possible (imaging such as ultrasound or CT helps), 7 to 8 probable, and 9 to 10 very probable. A score of 7 or more suggests high probability and surgical review.',
      'Ultrasound is the first-line imaging in children, young women and pregnancy.'],
    pearl: 'MANTRELS: Migration, Anorexia, Nausea, Tenderness (2), Rebound, Elevated temperature, Leucocytosis (2), Shift to left. A score of 7 or more means high probability.',
    faq: [['What does MANTRELS stand for?', 'Migration of pain, Anorexia, Nausea or vomiting, Tenderness in the right iliac fossa, Rebound tenderness, Elevated temperature, Leucocytosis, and Shift to the left.'],
      ['What is the maximum Alvarado score?', 'The maximum is 10 points.']] }
  ,{ slug: 'bishop-score-calculator', name: 'Bishop score', type: 'radio', unit: '',
    title: 'Bishop Score Calculator for Induction of Labour', short: 'Bishop score for cervical readiness',
    desc: 'Free Bishop score calculator. Score dilatation, effacement, station, consistency and position to see if the cervix is favourable for induction.',
    lead: 'Choose one option in each of the five groups. The score and the usual meaning appear below.',
    groups: [
      { l: 'Cervical dilatation', n: 'd', o: [['Closed', 0], ['1 to 2 cm', 1], ['3 to 4 cm', 2], ['5 cm or more', 3]] },
      { l: 'Effacement', n: 'e', o: [['0 to 30%', 0], ['40 to 50%', 1], ['60 to 70%', 2], ['80% or more', 3]] },
      { l: 'Station of the head', n: 's', o: [['−3', 0], ['−2', 1], ['−1 or 0', 2], ['+1 or +2', 3]] },
      { l: 'Cervical consistency', n: 'c', o: [['Firm', 0], ['Medium', 1], ['Soft', 2]] },
      { l: 'Cervical position', n: 'p', o: [['Posterior', 0], ['Mid-position', 1], ['Anterior', 2]] }],
    what: ['The Bishop score judges how ready the cervix is for labour using dilatation, effacement, station, consistency and position. The total runs from 0 to 13.',
      'A score of 8 or more is a favourable cervix, and induction is likely to succeed. A score of 5 or less is unfavourable, and the cervix is usually ripened first with a prostaglandin or a Foley catheter. 6 to 7 is intermediate.',
      'The modified Bishop score (Calkins) uses only dilatation, cervical length, station and consistency, so use the version your exam expects.'],
    pearl: 'Bishop 8 or more = favourable cervix, induce with oxytocin. Bishop 5 or less = unfavourable, ripen the cervix first (prostaglandin E2 or misoprostol, or Foley catheter).',
    faq: [['What Bishop score is favourable?', 'A score of 8 or more means a favourable cervix, and induction is likely to succeed.'],
      ['What do you do if the Bishop score is low?', 'Ripen the cervix first with a prostaglandin or a Foley catheter before oxytocin.']] }
];

// ---------- Calculator pages: scoring table, "what the score means" table and extra questions (SEO content) ----------
const CALC_RES = {
  'curb-65-calculator': { h: 'What the CURB-65 score means', rows: [['0 to 1', 'Low risk', 'Usually outpatient treatment'], ['2', 'Moderate risk', 'Short inpatient stay or closely supervised treatment'], ['3 to 5', 'Severe pneumonia', 'Consider ICU care']] },
  'wells-score-pulmonary-embolism-calculator': { h: 'What the Wells score means', rows: [['4 or less', 'PE unlikely (two-tier)', 'D-dimer is the usual next step'], ['Above 4', 'PE likely (two-tier)', 'CT pulmonary angiography (CTPA)'], ['Below 2', 'Low probability (three-tier)', ''], ['2 to 6', 'Moderate probability (three-tier)', ''], ['Above 6', 'High probability (three-tier)', '']] },
  'glasgow-coma-scale-calculator': { h: 'What the GCS total means', rows: [['13 to 15', 'Mild', ''], ['9 to 12', 'Moderate', ''], ['3 to 8', 'Severe (coma)', 'Think about securing the airway']] },
  'apgar-score-calculator': { h: 'What the Apgar score means', rows: [['7 to 10', 'Reassuring', 'Usually normal adaptation to life outside the womb'], ['4 to 6', 'Moderately low', 'The baby may need help with breathing or stimulation'], ['0 to 3', 'Very low', 'Needs immediate resuscitation']] },
  'child-pugh-score-calculator': { h: 'What the Child-Pugh class means', rows: [['5 to 6', 'Class A', 'Well compensated'], ['7 to 9', 'Class B', 'Significant functional compromise'], ['10 to 15', 'Class C', 'Decompensated, poor outcome, high surgical risk']] },
  'alvarado-score-calculator': { h: 'What the Alvarado score means', rows: [['1 to 4', 'Appendicitis unlikely', ''], ['5 to 6', 'Appendicitis possible', 'Imaging such as ultrasound or CT helps'], ['7 to 8', 'Appendicitis probable', 'Surgical review'], ['9 to 10', 'Appendicitis very probable', 'Surgical review']] },
  'bishop-score-calculator': { h: 'What the Bishop score means', rows: [['8 or more', 'Favourable cervix', 'Induction is likely to succeed'], ['6 to 7', 'Intermediate', ''], ['5 or less', 'Unfavourable cervix', 'Ripen first with a prostaglandin or a Foley catheter']] }
};
const CALC_FAQ2 = {
  'curb-65-calculator': [['Is CURB-65 used for hospital-acquired pneumonia?', 'No. It is meant for community-acquired pneumonia.'], ['What urea level counts in CURB-65?', 'Urea above 7 mmol/L (BUN above 19 mg/dL).'], ['What is CRB-65?', 'A version of the score without urea, so it can be used where blood tests are not available.']],
  'wells-score-pulmonary-embolism-calculator': [['What is the investigation of choice for pulmonary embolism?', 'CT pulmonary angiography (CTPA).'], ['What is the next test if PE is unlikely on the Wells score?', 'A D-dimer is the usual next step.'], ['What is the most common ECG finding in PE?', 'Sinus tachycardia. The classic S1Q3T3 pattern is insensitive.']],
  'glasgow-coma-scale-calculator': [['What is the highest GCS score?', '15, which is E4 V5 M6.'], ['Which part of the GCS predicts outcome best?', 'The best motor response.'], ['How should the GCS be written?', 'As its parts as well as the total, for example E3 V4 M5 = 12.']],
  'apgar-score-calculator': [['What Apgar score is normal?', 'A score of 7 to 10 is reassuring.'], ['Should resuscitation wait for the Apgar score?', 'No. Start resuscitation when needed, without waiting for the 1-minute score.'], ['Which Apgar signs guide resuscitation first?', 'Heart rate and respiration.']],
  'child-pugh-score-calculator': [['Which five items does the Child-Pugh score use?', 'Bilirubin, albumin, INR (or prothrombin time), ascites and hepatic encephalopathy.'], ['What is the range of the Child-Pugh score?', '5 to 15 points.'], ['Is Child-Pugh class C high risk for elective surgery?', 'Yes. Class C is a high-risk patient.']],
  'alvarado-score-calculator': [['Which Alvarado items count 2 points?', 'Tenderness in the right iliac fossa and leucocytosis.'], ['Which Alvarado score suggests surgical review?', 'A score of 7 or more suggests a high probability of appendicitis.'], ['Which imaging is first line for suspected appendicitis in children, young women and pregnancy?', 'Ultrasound.']],
  'bishop-score-calculator': [['What is the range of the Bishop score?', '0 to 13.'], ['What does a Bishop score of 6 to 7 mean?', 'It is intermediate, between an unfavourable and a favourable cervix.'], ['What is the modified Bishop score?', 'A version that uses only dilatation, cervical length, station and consistency.']]
};
const CALC_CSS2 = '.tw{overflow-x:auto;-webkit-overflow-scrolling:touch;margin:10px 0 18px}.ctbl{width:100%;border-collapse:collapse;font-size:14px;background:#fff;border:1px solid #F1D3DC}.ctbl th{background:#2A292F;color:#fff;text-align:left;padding:9px 10px;font-size:13px;vertical-align:bottom}.ctbl td{padding:9px 10px;border-top:1px solid #F6E6EB;vertical-align:top;line-height:1.4;word-break:normal;overflow-wrap:normal;hyphens:none}.ctbl th:last-child,.ctbl td:last-child.pt{white-space:nowrap;width:1%;text-align:center}.ctbl td.sc{white-space:nowrap;font-weight:700;color:#0B6F66}.ctbl td.it{font-weight:700;color:#0B6F66;width:34%}@media(max-width:480px){.ctbl{font-size:13px}.ctbl th,.ctbl td{padding:8px 7px}}';
function calcScoreTable(c) {
  const rows = c.type === 'check'
    ? c.fields.map(f => '<tr><td class="it">' + h(f.l) + '</td><td>' + h(f.s) + '</td><td class="pt">' + (f.v > 0 ? '+' + f.v : '0') + '</td></tr>').join('')
    : c.groups.map(g => g.o.map((o, i) => '<tr><td class="it">' + (i === 0 ? h(g.l) : '') + '</td><td>' + h(o[0]) + '</td><td class="pt">' + o[1] + '</td></tr>').join('')).join('');
  return '<h2>How the ' + h(c.name) + ' is calculated</h2><div class="tw"><table class="ctbl"><tr><th>' + (c.type === 'check' ? 'Item' : 'Parameter') + '</th><th>' + (c.type === 'check' ? 'Detail' : 'Finding') + '</th><th>Points</th></tr>' + rows + '</table></div>';
}
function calcResTable(c) {
  const r = CALC_RES[c.slug]; if (!r) return '';
  return '<h2>' + h(r.h) + '</h2><div class="tw"><table class="ctbl"><tr><th>Score</th><th>Meaning</th><th>Usual next step</th></tr>' +
    r.rows.map(x => '<tr><td class="sc">' + h(x[0]) + '</td><td>' + h(x[1]) + '</td><td>' + h(x[2] || '-') + '</td></tr>').join('') + '</table></div>';
}
const CALC_CSS = '.calc{margin:18px 0}.copt{display:flex;align-items:center;gap:12px;background:#fff;border:1.5px solid #F1D3DC;border-radius:14px;padding:13px 14px;margin-bottom:9px;cursor:pointer;-webkit-tap-highlight-color:transparent}.copt.on{border-color:#0F8F83;background:#EAF7F4}.copt input{width:20px;height:20px;accent-color:#0F8F83;flex:none;margin:0}.copt span{flex:1;min-width:0}.copt b{display:block;font-size:15px;color:#2A292F}.copt em{display:block;font-style:normal;font-size:12.5px;color:#857A81;margin-top:1px}.copt i{font-style:normal;font-weight:700;font-size:13px;color:#0B6F66;background:#DDF3EF;border-radius:10px;padding:2px 9px;flex:none}fieldset.cgrp{border:0;margin:0 0 16px;padding:0;min-width:0}fieldset.cgrp legend{font-weight:700;color:#2A292F;font-size:15px;margin-bottom:8px;padding:0}.cres{position:sticky;bottom:10px;background:#2A292F;color:#fff;border-radius:18px;padding:16px 18px;margin:16px 0;box-shadow:0 10px 28px rgba(42,41,47,.3)}.cres .sc{font-size:38px;font-weight:800;line-height:1;color:#F9CBD7}.cres .sc small{font-size:15px;color:#CDBFC6;font-weight:600;margin-left:6px}.cres .lv{font-weight:700;font-size:16px;margin-top:6px}.cres p{margin:4px 0 0;font-size:14px;color:#C5CFE2}.cres .rs{margin-top:10px;background:transparent;border:1.5px solid rgba(255,255,255,.35);color:#fff;border-radius:20px;padding:6px 14px;font:inherit;font-size:13px;cursor:pointer}.pearlbox{background:#FFF0F4;border:1px solid #EADFC0;border-left:4px solid #F2A0B5;border-radius:12px;padding:12px 14px;margin:18px 0;font-size:15px}.disc{font-size:12.5px;color:#857A81;margin:14px 0}.cgrid{display:grid;gap:10px}';
const CALC_JS = `(function(){var root=document.getElementById('calc');if(!root)return;var kind=root.getAttribute('data-calc');var out=document.getElementById('cres');
function f(n){return (Math.round(n*10)/10).toString();}
function sum(){var t=0;root.querySelectorAll('input:checked').forEach(function(i){t+=parseFloat(i.value)||0;});return t;}
function pick(n){var e=root.querySelector('input[name="'+n+'"]:checked');return e?parseFloat(e.value):null;}
function show(sc,max,lv,tx){out.innerHTML='<div class="sc">'+sc+(max?'<small>/ '+max+'</small>':'')+'</div><div class="lv">'+lv+'</div><p>'+tx+'</p><button type="button" class="rs" id="crs">Reset</button>';document.getElementById('crs').onclick=reset;}
function wait(t){out.innerHTML='<div class="lv">'+t+'</div>';}
function reset(){root.querySelectorAll('input').forEach(function(i){i.checked=false;});paint();upd();window.scrollTo({top:root.offsetTop-70,behavior:'smooth'});}
function paint(){root.querySelectorAll('.copt').forEach(function(l){var i=l.querySelector('input');l.classList.toggle('on',!!(i&&i.checked));});}
function upd(){paint();
if(kind==='curb-65'){var s=sum();var lv,tx;if(s<=1){lv='Low risk';tx='Usually outpatient treatment.';}else if(s===2){lv='Moderate risk';tx='Short inpatient stay or closely supervised treatment.';}else{lv='Severe pneumonia';tx='Consider ICU care.';}show(f(s),5,lv,tx);}
else if(kind==='wells-pe'){var w=sum();var two=w>4?'PE likely. Go to CT pulmonary angiography (CTPA).':'PE unlikely. D-dimer is the usual next step.';var three=w<2?'Low':(w<=6?'Moderate':'High');show(f(w),12.5,w>4?'PE likely':'PE unlikely',two+' Three-tier group: '+three+' probability.');}
else if(kind==='gcs'){var e=pick('e'),v=pick('v'),m=pick('m');if(e===null||v===null||m===null){wait('Choose one option in each of the three groups.');return;}var g=e+v+m;var lv2=g>=13?'Mild':(g>=9?'Moderate':'Severe (coma)');var tx2='E'+e+' V'+v+' M'+m+' = '+g+'.'+(g<=8?' A GCS of 8 or less is the classic point to think about securing the airway.':'');show(g,15,lv2,tx2);}
else if(kind==='apgar'){var ks=['a','p','g','c','r'],t=0;for(var k=0;k<ks.length;k++){var x=pick(ks[k]);if(x===null){wait('Choose one option in each of the five groups.');return;}t+=x;}var lv3=t>=7?'Reassuring':(t>=4?'Moderately low':'Very low');var tx3=t>=7?'Usually normal adaptation to life outside the womb.':(t>=4?'The baby may need help with breathing or stimulation.':'Needs immediate resuscitation.');show(t,10,lv3,tx3);}
else if(kind==='child-pugh'){var kc=['b','a','i','s','e'],tc=0;for(var m=0;m<kc.length;m++){var y=pick(kc[m]);if(y===null){wait('Choose one option in each of the five groups.');return;}tc+=y;}var lc=tc<=6?'Class A':(tc<=9?'Class B':'Class C');var xc=tc<=6?'Well-compensated liver disease.':(tc<=9?'Significant functional compromise.':'Decompensated disease with a poor outcome. High risk for elective surgery.');show(tc,15,lc,xc);}
else if(kind==='alvarado'){var av=sum();var la=av<=4?'Appendicitis unlikely':(av<=6?'Appendicitis possible':(av<=8?'Appendicitis probable':'Appendicitis very probable'));var xa=av<=4?'Observe, and re-examine if symptoms continue.':(av<=6?'Imaging (ultrasound or CT) helps to decide.':'High probability. Surgical review is usually needed.');show(f(av),10,la,xa);}
else if(kind==='bishop'){var kb=['d','e','s','c','p'],tb=0;for(var n=0;n<kb.length;n++){var z=pick(kb[n]);if(z===null){wait('Choose one option in each of the five groups.');return;}tb+=z;}var lb=tb>=8?'Favourable cervix':(tb>=6?'Intermediate':'Unfavourable cervix');var xb=tb>=8?'Induction is likely to succeed.':(tb>=6?'Induction may work. Consider ripening.':'Ripen the cervix first (prostaglandin or Foley catheter).');show(tb,13,lb,xb);}}
root.addEventListener('change',upd);root.addEventListener('click',function(ev){var l=ev.target.closest&&ev.target.closest('.copt');if(l)setTimeout(upd,0);});upd();})();`;
const CALC_KIND = { 'curb-65-calculator': 'curb-65', 'wells-score-pulmonary-embolism-calculator': 'wells-pe', 'glasgow-coma-scale-calculator': 'gcs', 'apgar-score-calculator': 'apgar', 'child-pugh-score-calculator': 'child-pugh', 'alvarado-score-calculator': 'alvarado', 'bishop-score-calculator': 'bishop' };
function calcFormHtml(c) {
  const pt = (v) => (v > 0 ? '+' + v : '0');
  if (c.type === 'check') {
    return c.fields.map(f => '<label class="copt"><input type="checkbox" value="' + f.v + '"><span><b>' + h(f.l) + '</b><em>' + h(f.s) + '</em></span><i>' + pt(f.v) + '</i></label>').join('');
  }
  return c.groups.map(g => '<fieldset class="cgrp"><legend>' + h(g.l) + '</legend>' +
    g.o.map(o => '<label class="copt"><input type="radio" name="' + g.n + '" value="' + o[1] + '"><span><b>' + h(o[0]) + '</b></span><i>' + o[1] + '</i></label>').join('') + '</fieldset>').join('');
}
function calcCta() {
  return '<div class="cta"><b>Turn scores into marks.</b><p>Try the free daily questions, then practise by subject with instant answers.</p><div class="cta-row"><a class="btn" href="/#freeHub">Free daily practice</a><a class="btn" href="/#join">Go Premium</a></div></div>';
}
function calcNotFound(site) {
  return htmlResponse(shell(site, { title: 'Page not found | PPTFMGEHUB', desc: 'This page was not found.', path: '/calculators', noindex: true,
    body: '<h1>Page not found</h1><p class="lead">That calculator does not exist.</p><p><a href="/calculators">See all calculators</a></p>' }), 404);
}
async function calcIndexPage(env, url) {
  const site = siteOf(env, url);
  const body = '<div class="crumbs"><a href="/">Home</a> › Calculators</div><h1>Free medical score calculators</h1>' +
    '<p class="lead">Quick calculators for scores that FMGE asks again and again. They work on your phone, with no sign-in.</p>' +
    CALCS.map(c => '<a class="item" href="/calculators/' + c.slug + '"><span class="pill t">Calculator</span><b>' + h(c.title) + '</b><span class="s">' + h(c.desc) + '</span></a>').join('') +
    '<p class="disc">' + h(CALC_DISCLAIMER) + '</p>' + calcCta();
  return htmlResponse(shell(site, { title: 'Free Medical Score Calculators: Child-Pugh, Alvarado, Bishop, CURB-65, Wells, GCS, Apgar | PPTFMGEHUB',
    desc: 'Free calculators for Child-Pugh, Alvarado, Bishop, CURB-65, Wells score for PE, Glasgow Coma Scale and Apgar score. Made for FMGE revision.', path: '/calculators', body,
    ld: [crumbLd(site, [['Home', '/'], ['Calculators', '/calculators']])] }));
}
async function calcPage(env, url, slug) {
  const site = siteOf(env, url);
  const c = CALCS.find(x => x.slug === slug);
  if (!c) return calcNotFound(site);
  const path = '/calculators/' + c.slug;
  const others = CALCS.filter(x => x.slug !== c.slug);
  const faqAll = c.faq.concat(CALC_FAQ2[c.slug] || []);
  const body = '<style>' + CALC_CSS + CALC_CSS2 + '</style><div class="crumbs"><a href="/">Home</a> › <a href="/calculators">Calculators</a> › ' + h(c.name) + '</div>' +
    '<span class="pill t">Calculator</span><h1>' + h(c.title) + '</h1><p class="lead">' + h(c.lead) + '</p>' +
    '<div class="calc" id="calc" data-calc="' + CALC_KIND[c.slug] + '">' + calcFormHtml(c) + '</div>' +
    '<div class="cres" id="cres" aria-live="polite"></div>' +
    '<p class="disc">' + h(CALC_DISCLAIMER) + '</p>' +
    '<div class="body"><h2>About the ' + h(c.name) + '</h2>' + c.what.map(t => '<p>' + h(t) + '</p>').join('') + '</div>' +
    '<div class="pearlbox"><b>FMGE pearl:</b> ' + h(c.pearl) + '</div>' +
    '<div class="body">' + calcScoreTable(c) + calcResTable(c) + '</div>' +
    '<div class="body"><h2>Common questions</h2>' + faqAll.map(q => '<p><b>' + h(q[0]) + '</b><br>' + h(q[1]) + '</p>').join('') + '</div>' +
    '<p class="disc">Revising for the exam? See <a href="/study-tips">FMGE study tips</a> and the <a href="/#freeHub">free daily questions</a>.</p>' +
    calcCta() + '<h2>More calculators</h2>' + others.map(o => '<a class="item" href="/calculators/' + o.slug + '"><b>' + h(o.title) + '</b><span class="s">' + h(o.short) + '</span></a>').join('') +
    '<script>' + CALC_JS + '</script>';
  return htmlResponse(shell(site, { title: c.title + ' | PPTFMGEHUB', desc: c.desc, path, body,
    ld: [crumbLd(site, [['Home', '/'], ['Calculators', '/calculators'], [c.name, path]]),
      { '@context': 'https://schema.org', '@type': 'MedicalWebPage', name: c.title, url: site + path, description: c.desc, audience: { '@type': 'EducationalAudience', educationalRole: 'student' }, about: { '@type': 'MedicalEntity', name: c.name }, mainEntity: { '@type': 'WebApplication', name: c.title, applicationCategory: 'EducationalApplication', operatingSystem: 'Any (web browser)', url: site + path, isAccessibleForFree: true, offers: { '@type': 'Offer', price: '0', priceCurrency: 'INR' } } },
      { '@context': 'https://schema.org', '@type': 'FAQPage', mainEntity: faqAll.map(q => ({ '@type': 'Question', name: q[0], acceptedAnswer: { '@type': 'Answer', text: q[1] } })) }] }));
}


// ---------- Clinical sign pages: /sign and /sign/<name> (free, no sign-in, for Google) ----------
// Each sign: name, disease, desc (one line), g (group: two options in the practice question never mean the same disease),
// sub (subject), how (how it is elicited), pearl (exam pearl), r (names of related signs).
const SIGNS_A = [["Cullen sign", "Acute haemorrhagic pancreatitis", "Bluish discolouration around the umbilicus from retroperitoneal bleeding."], ["Grey Turner sign", "Acute haemorrhagic pancreatitis", "Bruising over the flanks from retroperitoneal bleeding."], ["Murphy sign", "Acute cholecystitis", "Breath stops on deep inspiration while the RUQ is pressed."], ["Courvoisier law", "Carcinoma head of pancreas / periampullary", "Palpable non-tender gallbladder with painless jaundice. Stones are unlikely."], ["Charcot triad", "Ascending cholangitis", "Fever, jaundice and RUQ pain."], ["Reynolds pentad", "Severe ascending cholangitis", "Charcot triad plus hypotension and altered mental status."], ["Rovsing sign", "Acute appendicitis", "Pain in the right iliac fossa when the left iliac fossa is pressed."], ["Psoas sign", "Retrocaecal appendicitis", "Pain on extending the right hip."], ["Obturator sign", "Pelvic appendicitis", "Pain on internal rotation of the flexed hip."], ["Kehr sign", "Splenic rupture", "Left shoulder tip pain from diaphragmatic irritation."], ["Trousseau sign (latent tetany)", "Hypocalcaemia", "Carpal spasm after inflating a BP cuff above systolic pressure for 3 minutes."], ["Chvostek sign", "Hypocalcaemia", "Facial twitch on tapping the facial nerve in front of the ear."], ["Kussmaul sign", "Constrictive pericarditis", "JVP rises instead of falling on inspiration."], ["Pulsus paradoxus", "Cardiac tamponade", "Systolic BP falls by more than 10 mmHg on inspiration."], ["Beck triad", "Cardiac tamponade", "Hypotension, raised JVP and muffled heart sounds."], ["Argyll Robertson pupil", "Neurosyphilis", "Pupil accommodates but does not react to light."], ["Cushing triad", "Raised intracranial pressure", "Hypertension, bradycardia and irregular breathing."], ["Babinski sign", "Upper motor neuron lesion", "Great toe goes up on stroking the sole."], ["Kernig sign", "Meningitis", "Cannot fully extend the knee when the hip is flexed."], ["Brudzinski sign", "Meningitis", "Bending the neck makes the hips and knees flex."], ["Romberg sign", "Sensory (dorsal column) ataxia", "Loses balance with eyes closed, but not with eyes open."], ["Gowers sign", "Duchenne muscular dystrophy", "Child climbs up his own legs to stand, from proximal muscle weakness."], ["Homan sign", "Deep vein thrombosis", "Calf pain on dorsiflexion of the foot. Not a reliable sign."], ["Hutchinson sign", "Herpes zoster ophthalmicus", "Vesicles on the tip of the nose show nasociliary nerve involvement."], ["Koplik spots", "Measles", "Small white spots on the buccal mucosa before the rash."], ["Auspitz sign", "Psoriasis", "Pinpoint bleeding when a scale is scraped off."], ["Nikolsky sign", "Pemphigus vulgaris", "Top layer of skin slips off with sideways pressure."], ["Lhermitte sign", "Multiple sclerosis", "Electric shock down the spine on bending the neck."], ["Trendelenburg sign", "Weak gluteus medius (superior gluteal nerve) or hip disease", "Pelvis drops on the opposite side when standing on the affected leg."], ["Dalrymple sign", "Graves disease (thyroid eye disease)", "Upper eyelid retraction that shows the white above the iris."]];
const SIGNS_AX = [
  { g: 'panc', sub: 'Surgery', how: 'Look at the skin around the umbilicus. Blood from the inflamed retroperitoneum tracks along the falciform ligament to the umbilicus and shows as bluish discolouration.', pearl: 'Cullen = Centre (umbilicus). Both Cullen and Grey Turner signs are late and uncommon, and suggest severe necrotising pancreatitis. Cullen sign was first described in ruptured ectopic pregnancy.', r: ['Grey Turner sign'] },
  { g: 'panc', sub: 'Surgery', how: 'Look at the flanks. Blood tracks through the retroperitoneal planes to the flank skin and causes bruising.', pearl: 'Grey Turner = flank. It usually appears a day or more after the onset of pancreatitis, so its absence on day 1 does not rule out severe disease.', r: ['Cullen sign'] },
  { g: 'chole', sub: 'Surgery', how: 'Press the right subcostal area (gallbladder point) and ask the patient to breathe in deeply. The inflamed gallbladder touches the examining hand and the patient suddenly stops inspiring.', pearl: 'Positive Murphy sign = inspiratory arrest. The sonographic Murphy sign is the same test done with the ultrasound probe over the gallbladder.', r: ['Charcot triad', 'Courvoisier law'] },
  { g: 'pca', sub: 'Surgery', how: 'In a patient with jaundice, feel for the gallbladder in the right upper abdomen. It is felt as a smooth, non-tender, distended lump.', pearl: 'A gallbladder already scarred by stones cannot distend, so a palpable non-tender gallbladder with painless jaundice points to malignant obstruction such as carcinoma of the head of the pancreas. Exceptions exist, so it is a law, not an absolute rule.', r: ['Murphy sign'] },
  { g: 'angio', sub: 'Surgery', how: 'It is a clinical triad: fever (often with chills), jaundice and right upper quadrant pain.', pearl: 'Charcot triad = ascending cholangitis. Do not confuse it with the Charcot triad of multiple sclerosis (scanning speech, intention tremor, nystagmus).', r: ['Reynolds pentad'] },
  { g: 'angio', sub: 'Surgery', how: 'It is the Charcot triad plus hypotension and altered mental status.', pearl: 'Reynolds pentad marks severe (suppurative) cholangitis and needs urgent biliary drainage along with antibiotics and resuscitation.', r: ['Charcot triad'] },
  { g: 'app', sub: 'Surgery', how: 'Press deeply in the left iliac fossa. Pain is felt in the right iliac fossa. It is called indirect tenderness.', pearl: 'Rovsing sign is an indirect sign. The other classic appendicitis signs are the Psoas sign (retrocaecal) and the Obturator sign (pelvic).', r: ['Psoas sign', 'Obturator sign', 'McBurney sign'] },
  { g: 'app', sub: 'Surgery', how: 'Lay the patient on the left side and extend the right hip. Pain suggests an inflamed appendix lying on the psoas muscle.', pearl: 'Psoas sign = retrocaecal (retroperitoneal) appendix. The patient often lies with the right hip flexed to ease the pain.', r: ['Rovsing sign', 'Obturator sign'] },
  { g: 'app', sub: 'Surgery', how: 'Flex the hip and knee, then rotate the hip internally. Pain in the hypogastrium points to an inflamed appendix touching the obturator internus.', pearl: 'Obturator sign = pelvic appendix. It can also be positive with other pelvic inflammation touching the obturator internus.', r: ['Psoas sign', 'Rovsing sign'] },
  { g: 'spleen', sub: 'Surgery', how: 'Ask about pain at the tip of the left shoulder. It is often noticed when the patient lies flat or with the legs raised.', pearl: 'Kehr sign is referred pain through the phrenic nerve (C3 to C5) from blood or irritation under the diaphragm. It can also occur with a ruptured ectopic pregnancy or other causes of diaphragmatic irritation.', r: [] },
  { g: 'ca', sub: 'Medicine', how: 'Inflate a blood pressure cuff above the systolic pressure for about 3 minutes. Carpal spasm follows, with flexed wrist and fingers and an adducted thumb (obstetrician hand).', pearl: 'Trousseau sign is more specific for hypocalcaemia than Chvostek sign. Do not confuse it with the Trousseau sign of malignancy (migratory thrombophlebitis).', r: ['Chvostek sign'] },
  { g: 'ca', sub: 'Medicine', how: 'Tap over the facial nerve just in front of the ear. The facial muscles on that side twitch.', pearl: 'Chvostek sign is less specific because some healthy people have it. Both signs show neuromuscular irritability from low ionised calcium.', r: ['Trousseau sign (latent tetany)'] },
  { g: 'peri', sub: 'Medicine', how: 'Watch the jugular venous pressure while the patient breathes. It rises, or fails to fall, during inspiration.', pearl: 'Kussmaul sign is seen in constrictive pericarditis, restrictive cardiomyopathy and right heart failure. Do not confuse it with Kussmaul breathing (deep, fast breathing of metabolic acidosis).', r: ['Pulsus paradoxus'] },
  { g: 'tamp', sub: 'Medicine', how: 'Measure the systolic pressure with a cuff while the patient breathes normally and compare it between expiration and inspiration. A fall of more than 10 mmHg on inspiration is abnormal.', pearl: 'Classic in cardiac tamponade. It is also seen in severe asthma and COPD. It is an exaggeration of a normal fall in pressure on inspiration, not a truly paradoxical pulse.', r: ['Beck triad', 'Kussmaul sign'] },
  { g: 'tamp', sub: 'Medicine', how: 'Look for three findings together: low blood pressure, raised jugular venous pressure and muffled heart sounds.', pearl: 'Beck triad is the classic picture of acute cardiac tamponade. Pericardiocentesis is the life-saving treatment.', r: ['Pulsus paradoxus'] },
  { g: 'syph', sub: 'Medicine', how: 'Shine a light in the eye, then ask the patient to look at a near object. The small, irregular pupil constricts for near but not to light (light-near dissociation).', pearl: 'Argyll Robertson pupil: the Accommodation Reflex is Present but the light reflex is absent (ARP). Neurosyphilis is the classic cause.', r: [] },
  { g: 'icp', sub: 'Medicine', how: 'Look for hypertension (often with a wide pulse pressure), bradycardia and irregular breathing.', pearl: 'Cushing triad is a late sign of raised intracranial pressure and impending herniation.', r: [] },
  { g: 'umn', sub: 'Medicine', how: 'Stroke the outer edge of the sole from the heel towards the toes. The great toe goes up (extends) and the other toes fan out.', pearl: 'A Babinski response is normal in infants up to about 2 years. In older children and adults it points to an upper motor neuron lesion.', r: [] },
  { g: 'mening', sub: 'Medicine', how: 'With the patient lying down, flex the hip and knee to 90 degrees, then try to extend the knee. Pain and hamstring resistance make it positive.', pearl: 'Kernig = Knee (leg). Brudzinski = neck. Both signs have low sensitivity, so a negative test does not rule out meningitis.', r: ['Brudzinski sign'] },
  { g: 'mening', sub: 'Medicine', how: 'Passively flex the patient neck. The hips and knees flex on their own.', pearl: 'Brudzinski neck sign = neck. Kernig sign = leg. Both are low-sensitivity signs of meningeal irritation.', r: ['Kernig sign'] },
  { g: 'ataxia', sub: 'Medicine', how: 'Ask the patient to stand with the feet together. Compare balance with eyes open and eyes closed. Swaying or falling with eyes closed is positive.', pearl: 'Positive Romberg = loss of proprioception (dorsal column disease such as tabes dorsalis or vitamin B12 deficiency). In cerebellar ataxia the patient is unsteady even with eyes open.', r: [] },
  { g: 'dmd', sub: 'Paediatrics', how: 'Ask the child to stand up from the floor. The child places the hands on the knees and thighs and pushes up.', pearl: 'Gowers sign shows proximal (pelvic girdle) muscle weakness. In Duchenne muscular dystrophy, look also for calf pseudohypertrophy and a very high serum CK.', r: [] },
  { g: 'dvt', sub: 'Surgery', how: 'With the knee straight, passively dorsiflex the foot. Pain in the calf is called a positive sign.', pearl: 'Homan sign is unreliable because it has low sensitivity and specificity. Diagnosis of DVT depends on the Wells score, D-dimer and a Doppler ultrasound.', r: [] },
  { g: 'hzo', sub: 'Medicine', how: 'In a patient with herpes zoster of the forehead, look at the tip and side of the nose for vesicles.', pearl: 'Hutchinson sign predicts eye involvement because the nasociliary nerve supplies both the nasal tip and the eye. Do not confuse it with Hutchinson teeth (congenital syphilis).', r: [] },
  { g: 'measles', sub: 'Paediatrics', how: 'Look at the inside of the cheek opposite the molars. Tiny white spots on a red base appear, often described as grains of salt.', pearl: 'Koplik spots are pathognomonic of measles and appear 1 to 2 days before the rash. The rash begins on the face and behind the ears.', r: ['Forchheimer spots'] },
  { g: 'psor', sub: 'Dermatology', how: 'Scrape a psoriatic scale gently. After the scale layers are removed, tiny bleeding points appear.', pearl: 'Auspitz sign is typical of psoriasis. Other classic signs are the candle grease sign and the Koebner phenomenon.', r: [] },
  { g: 'pem', sub: 'Dermatology', how: 'Apply sideways pressure to normal-looking skin near a blister. The top layer of the skin slips off.', pearl: 'Nikolsky sign is positive in pemphigus vulgaris, toxic epidermal necrolysis and staphylococcal scalded skin syndrome. It is usually negative in bullous pemphigoid.', r: [] },
  { g: 'ms', sub: 'Medicine', how: 'Flex the patient neck. An electric shock-like sensation runs down the spine and sometimes into the limbs.', pearl: 'Lhermitte sign comes from dorsal column (cervical cord) demyelination. It is seen in multiple sclerosis, and also in vitamin B12 deficiency, cervical spondylosis and radiation myelopathy.', r: [] },
  { g: 'trend', sub: 'Orthopaedics', how: 'Ask the patient to stand on one leg. In a positive test the pelvis drops on the opposite, unsupported side.', pearl: 'The weak side is the side of the standing leg (hip abductors, gluteus medius, superior gluteal nerve). It is seen in developmental dysplasia of the hip, polio and coxa vara.', r: [] },
  { g: 'graves', sub: 'Medicine', how: 'Look at the eyes. The upper eyelid sits higher than normal and the white of the eye (sclera) shows above the iris.', pearl: 'Dalrymple sign is lid retraction. Other thyroid eye signs are the Von Graefe sign (lid lag), Stellwag sign (infrequent blinking) and Joffroy sign (no forehead wrinkling on looking up).', r: [] }
];
// More high-yield signs for FMGE
const SIGNS_B = [
  { name: 'Pemberton sign', disease: 'Retrosternal goitre (thoracic inlet obstruction)', desc: 'Facial flushing, neck vein distension and stridor when both arms are raised above the head.', g: 'graves', sub: 'Surgery',
    how: 'Ask the patient to raise both arms above the head and hold them there for about one minute. Look for a flushed face, distended neck veins and difficulty in breathing.',
    pearl: 'Pemberton sign shows obstruction at the thoracic inlet. It is classically described with a retrosternal goitre and is also seen in superior vena cava syndrome.', r: ['Dalrymple sign'] },
  { name: 'Kayser-Fleischer ring', disease: 'Wilson disease', desc: 'Golden-brown ring at the edge of the cornea from copper deposition in Descemet membrane.', g: 'wilson', sub: 'Medicine',
    how: 'Look at the edge of the cornea. A slit-lamp examination shows the golden-brown or greenish ring. It may be seen with the naked eye when it is dense.',
    pearl: 'Wilson disease is an autosomal recessive ATP7B defect with low serum ceruloplasmin and high urinary copper. The ring is present in almost all patients with neurological features. It is not fully specific and can occur in chronic cholestatic liver disease.', r: [] },
  { name: 'Cherry-red spot', disease: 'Tay-Sachs disease', desc: 'Red fovea standing out against a pale white macula.', g: 'tay', sub: 'Paediatrics',
    how: 'Examine the fundus with an ophthalmoscope. The fovea has no ganglion cells, so it stays red while the surrounding macula looks pale.',
    pearl: 'Tay-Sachs disease is hexosaminidase A deficiency with hyperacusis (exaggerated startle) and no hepatosplenomegaly. A cherry-red spot also occurs in Niemann-Pick disease and in central retinal artery occlusion.', r: [] },
  { name: 'Corrigan sign', disease: 'Aortic regurgitation', desc: 'Visible, forceful pulsation of the carotid arteries in the neck.', g: 'ar', sub: 'Medicine',
    how: 'Look at the neck of the patient. Vigorous carotid pulsations are visible, with a rapid upstroke and a quick collapse.',
    pearl: 'Corrigan = Carotids. Other peripheral signs of severe aortic regurgitation are Quincke sign, de Musset sign, Duroziez sign and the water-hammer pulse. A wide pulse pressure is the common link.', r: ['Quincke sign', 'de Musset sign'] },
  { name: 'Quincke sign', disease: 'Aortic regurgitation', desc: 'Visible pulsation of the nail bed capillaries with each heartbeat.', g: 'ar', sub: 'Medicine',
    how: 'Press lightly on the tip of the nail. A red and white flush alternates in time with the pulse.',
    pearl: 'Quincke sign reflects a wide pulse pressure. It can also be seen in other high-output states such as thyrotoxicosis and severe anaemia.', r: ['Corrigan sign', 'de Musset sign'] },
  { name: 'de Musset sign', disease: 'Aortic regurgitation', desc: 'Rhythmic bobbing of the head with each heartbeat.', g: 'ar', sub: 'Medicine',
    how: 'Watch the head of the seated patient at rest. The head nods in time with the pulse.',
    pearl: 'De Musset sign is a peripheral sign of severe aortic regurgitation. Do not confuse it with Duroziez sign, a to-and-fro murmur over the femoral artery heard when the stethoscope presses lightly on it.', r: ['Corrigan sign', 'Quincke sign'] },
  { name: 'Janeway lesion', disease: 'Infective endocarditis', desc: 'Painless red macules on the palms and soles from septic emboli.', g: 'ie', sub: 'Medicine',
    how: 'Inspect the palms and soles. Small, flat, non-tender red or haemorrhagic macules are seen.',
    pearl: 'Janeway lesions are painless and come from septic microemboli. Osler nodes are painful and are an immune-complex phenomenon. Remember: Osler = Ouch.', r: ['Osler node'] },
  { name: 'Osler node', disease: 'Infective endocarditis', desc: 'Painful, tender red nodules on the pulp of the fingers and toes.', g: 'ie', sub: 'Medicine',
    how: 'Look at the finger and toe pads. Tender, raised red-purple nodules are seen, which last for hours to days.',
    pearl: 'Osler nodes are painful and immune-mediated. Janeway lesions are painless and embolic. Roth spots in the retina are another immune sign of infective endocarditis.', r: ['Janeway lesion'] },
  { name: 'Tinel sign', disease: 'Carpal tunnel syndrome', desc: 'Tingling in the hand on tapping over the median nerve at the wrist.', g: 'cts', sub: 'Orthopaedics',
    how: 'Tap over the carpal tunnel on the front of the wrist. Tingling in the thumb, index, middle and half of the ring finger makes the test positive.',
    pearl: 'Tinel sign has low sensitivity. The Phalen test (wrist held flexed for 60 seconds) is another bedside test, and nerve conduction study confirms the diagnosis.', r: [] },
  { name: 'Froment sign', disease: 'Ulnar nerve palsy', desc: 'Patient bends the tip of the thumb to hold paper because adductor pollicis is weak.', g: 'ulnar', sub: 'Orthopaedics',
    how: 'Ask the patient to hold a sheet of paper between the thumb and the index finger while you pull it away. The patient bends the thumb tip joint (flexor pollicis longus, median nerve) to hold on.',
    pearl: 'Adductor pollicis is supplied by the ulnar nerve. Other features of ulnar palsy are claw hand and loss of sensation over the little finger. The claw is more marked in a distal lesion (ulnar paradox).', r: [] },
  { name: 'Chadwick sign', disease: 'Early pregnancy', desc: 'Bluish discolouration of the vagina and cervix in early pregnancy.', g: 'preg', sub: 'Obstetrics',
    how: 'On speculum examination the vagina and cervix look bluish-violet because of increased blood supply.',
    pearl: 'Chadwick sign appears at about 6 to 8 weeks. It is a probable sign of pregnancy, not a positive sign. Positive signs are the fetal heart sound, fetal movements felt by the examiner and fetal parts or heartbeat on ultrasound.', r: ['Hegar sign', 'Goodell sign'] },
  { name: 'Hegar sign', disease: 'Early pregnancy', desc: 'Softening of the lower uterine segment (isthmus) in early pregnancy.', g: 'preg', sub: 'Obstetrics',
    how: 'On bimanual examination the isthmus feels soft, so the fingers inside the vagina and the hand on the abdomen seem to nearly meet.',
    pearl: 'Hegar sign is seen at about 6 to 10 weeks. Chadwick sign is the colour change and Goodell sign is the softening of the cervix.', r: ['Chadwick sign', 'Goodell sign'] },
  { name: 'Goodell sign', disease: 'Early pregnancy', desc: 'Softening of the cervix in early pregnancy.', g: 'preg', sub: 'Obstetrics',
    how: 'On vaginal examination the cervix feels soft like the lips. A non-pregnant cervix feels firm like the tip of the nose.',
    pearl: 'Goodell = cervix. Hegar = isthmus. Chadwick = colour. All three are probable signs of early pregnancy.', r: ['Chadwick sign', 'Hegar sign'] },
  { name: 'Spalding sign', disease: 'Intrauterine fetal death', desc: 'Overlapping of the fetal skull bones on X-ray after fetal death.', g: 'iufd', sub: 'Obstetrics',
    how: 'On a plain X-ray of the abdomen or on ultrasound, the skull bones overlap because the brain liquefies and the head shrinks. It appears about one week after death.',
    pearl: 'Spalding sign is seen about 7 days after fetal death. Other radiological signs are Robert sign (gas in the fetal heart and great vessels) and hyperflexion of the fetal spine.', r: [] },
  { name: 'Turtle sign', disease: 'Shoulder dystocia', desc: 'Fetal head pulls back tight against the perineum after it is delivered.', g: 'sd', sub: 'Obstetrics',
    how: 'After the head is delivered, it retracts against the perineum like a turtle pulling into its shell, and the head does not turn to its normal position.',
    pearl: 'In shoulder dystocia the anterior shoulder is stuck behind the pubic symphysis. The first manoeuvre is McRoberts with suprapubic pressure. Fundal pressure must not be used.', r: [] },
  { name: 'Chandelier sign', disease: 'Pelvic inflammatory disease', desc: 'Severe pain on moving the cervix, so the patient jumps up as if to grab a chandelier.', g: 'pid', sub: 'Gynaecology',
    how: 'On bimanual examination, gently move the cervix from side to side. Pain so severe that the patient lifts off the bed shows cervical motion tenderness.',
    pearl: 'Cervical motion tenderness is one of the minimum criteria for starting treatment of pelvic inflammatory disease. It can also be present in ectopic pregnancy and other pelvic inflammation.', r: [] },
  { name: 'McBurney sign', disease: 'Acute appendicitis', desc: 'Maximum tenderness at McBurney point, one third of the way from the right ASIS to the umbilicus.', g: 'app', sub: 'Surgery',
    how: 'Draw an imaginary line from the right anterior superior iliac spine to the umbilicus. Press at the junction of its lateral one third and medial two thirds.',
    pearl: 'McBurney point is the surface marking of the base of the appendix. Appendicectomy is often done through the gridiron (McBurney) or the Lanz incision.', r: ['Rovsing sign', 'Psoas sign'] },
  { name: 'Sister Mary Joseph nodule', disease: 'Metastatic intra-abdominal cancer (often gastric)', desc: 'Hard nodule at the umbilicus from the spread of an intra-abdominal cancer.', g: 'pca', sub: 'Surgery',
    how: 'Look at and feel the umbilicus. A firm, painless nodule is a metastasis, usually from the stomach, ovary, colon or pancreas.',
    pearl: 'It shows advanced disease with a poor outlook. A biopsy of the nodule confirms the diagnosis.', r: ['Troisier sign'] },
  { name: 'Troisier sign', disease: 'Gastric carcinoma', desc: 'Hard, enlarged left supraclavicular lymph node (Virchow node).', g: 'pca', sub: 'Surgery',
    how: 'Feel above the left collar bone. A hard, fixed lymph node makes the sign positive.',
    pearl: 'The Virchow node is classically linked with gastric cancer because tumour cells reach it through the thoracic duct. It can also come from other abdominal or chest cancers.', r: ['Sister Mary Joseph nodule'] },
  { name: 'Double bubble sign', disease: 'Duodenal atresia', desc: 'Two gas bubbles, the stomach and the duodenal cap, with no gas beyond them on X-ray.', g: 'duod', sub: 'Radiology',
    how: 'On a plain X-ray of the abdomen of a newborn, look for two air bubbles in the upper abdomen and absent gas in the rest of the bowel.',
    pearl: 'Duodenal atresia is strongly linked with Down syndrome (trisomy 21). Bilious vomiting from the first day of life is typical, and duodenoduodenostomy is the treatment.', r: [] },
  { name: "Bird's beak sign", disease: 'Achalasia cardia', desc: 'Smooth tapering of the lower oesophagus on a barium swallow.', g: 'gi2', sub: 'Radiology',
    how: 'On a barium swallow, the dilated oesophagus ends in a smooth, tapered narrowing at its lower end, like a bird beak.',
    pearl: 'Achalasia is due to loss of inhibitory neurons in the myenteric plexus. Manometry is the gold standard and shows failure of the lower oesophageal sphincter to relax. A similar beak is seen on contrast studies in sigmoid volvulus.', r: ['Coffee bean sign'] },
  { name: 'Coffee bean sign', disease: 'Sigmoid volvulus', desc: 'Huge gas-filled bowel loop shaped like a coffee bean on an abdominal X-ray.', g: 'gi2', sub: 'Radiology',
    how: 'On a plain X-ray, a hugely dilated loop of bowel rises out of the pelvis, with a central line like the cleft of a coffee bean.',
    pearl: 'Sigmoid volvulus is seen in older patients with chronic constipation. Early treatment is sigmoidoscopic decompression with a rectal tube, followed by elective sigmoid colectomy. The sign can also be seen in caecal volvulus.', r: ["Bird's beak sign"] },
  { name: 'Steeple sign', disease: 'Croup (laryngotracheobronchitis)', desc: 'Narrowing of the airway below the vocal cords on a frontal neck X-ray.', g: 'croup', sub: 'Paediatrics',
    how: 'On a frontal (AP) X-ray of the neck, the airway below the vocal cords tapers like the steeple of a church.',
    pearl: 'Croup is usually caused by parainfluenza virus and gives a barking cough and stridor. Treatment is a dose of dexamethasone, with nebulised adrenaline for severe cases. Do not confuse it with the thumb sign of epiglottitis.', r: ['Thumb sign'] },
  { name: 'Thumb sign', disease: 'Acute epiglottitis', desc: 'Swollen epiglottis that looks like a thumb on a lateral neck X-ray.', g: 'epig', sub: 'Paediatrics',
    how: 'On a lateral X-ray of the neck, the epiglottis looks swollen and rounded like the tip of a thumb.',
    pearl: 'Epiglottitis was classically caused by Haemophilus influenzae type b and is now uncommon after Hib vaccination. The child sits leaning forward and drooling. Do not examine the throat with a spatula, and secure the airway first.', r: ['Steeple sign'] },
  { name: 'Bamboo spine', disease: 'Ankylosing spondylitis', desc: 'Fused vertebrae with a smooth outline on X-ray, like a bamboo stick.', g: 'as', sub: 'Orthopaedics',
    how: 'On a spine X-ray, syndesmophytes join the vertebrae and give a smooth, rigid column. Sacroiliitis is the earliest finding.',
    pearl: 'Ankylosing spondylitis is associated with HLA-B27. The Schober test is reduced, posture becomes stooped and uveitis can occur. NSAIDs are the first-line treatment.', r: [] },
  { name: 'Onion peel appearance', disease: 'Ewing sarcoma', desc: 'Layered periosteal reaction around the shaft of a long bone on X-ray.', g: 'bonetm', sub: 'Orthopaedics',
    how: 'On an X-ray, the periosteum is raised in several layers around the shaft of a long bone, like the layers of an onion.',
    pearl: 'Ewing sarcoma has the t(11;22) translocation (EWS-FLI1), shows small round blue cells that are CD99 positive, and occurs in the diaphysis of long bones in children.', r: ['Sunburst appearance'] },
  { name: 'Sunburst appearance', disease: 'Osteosarcoma', desc: 'Bone spicules radiating outwards from the cortex on X-ray.', g: 'bonetm', sub: 'Orthopaedics',
    how: 'On an X-ray, new bone spicules radiate outwards from the metaphysis. The raised periosteum at the edge of the tumour forms a Codman triangle.',
    pearl: 'Osteosarcoma is the commonest primary malignant bone tumour in children and adolescents, classically around the knee. It is linked to RB gene mutations.', r: ['Onion peel appearance'] },
  { name: 'String sign of Kantor', disease: 'Crohn disease', desc: 'Long, thin, narrowed segment of terminal ileum on a barium study.', g: 'crohn', sub: 'Radiology',
    how: 'On a barium follow-through, the terminal ileum looks like a thin thread because of spasm and stricture.',
    pearl: 'Crohn disease has skip lesions, transmural inflammation, granulomas and cobblestone mucosa. Ulcerative colitis gives the lead-pipe colon on a barium enema.', r: [] },
  { name: 'Kerley B lines', disease: 'Interstitial pulmonary oedema (left heart failure)', desc: 'Short horizontal lines at the lung bases reaching the pleural edge on a chest X-ray.', g: 'oedema', sub: 'Radiology',
    how: 'On a chest X-ray, look at the costophrenic angles for thin, short horizontal lines about 1 to 2 cm long that touch the pleural surface.',
    pearl: 'Kerley B lines show thickened interlobular septa. They are classically seen in left heart failure and mitral stenosis, and also in lymphangitis carcinomatosa and interstitial lung disease.', r: [] },
  { name: 'Wickham striae', disease: 'Lichen planus', desc: 'Fine white lacy lines over flat-topped purple papules.', g: 'lp', sub: 'Dermatology',
    how: 'Look at the surface of the papules, especially after applying a drop of oil or water. Fine white lacy lines are seen. They are also seen on the inside of the cheek.',
    pearl: 'Lichen planus has the 6 Ps: purple, polygonal, pruritic, planar, papules and plaques. The Koebner phenomenon is positive and the mouth is often involved.', r: [] },
  { name: 'Pastia lines', disease: 'Scarlet fever', desc: 'Dark red lines in the skin folds in scarlet fever.', g: 'scarlet', sub: 'Paediatrics',
    how: 'Look at the skin folds of the armpits, elbows and groins. Dark red linear streaks are seen.',
    pearl: 'Scarlet fever is caused by the erythrogenic toxin of group A streptococcus. Other features are the strawberry tongue, sandpaper rash and circumoral pallor. Penicillin is the treatment.', r: [] },
  { name: 'Forchheimer spots', disease: 'Rubella', desc: 'Small red spots on the soft palate in rubella.', g: 'rubella', sub: 'Paediatrics',
    how: 'Look at the soft palate. Small red spots (petechiae) may be seen before the rash appears.',
    pearl: 'Rubella (German measles) also has tender postauricular, occipital and suboccipital lymph nodes. Congenital rubella causes cataract, patent ductus arteriosus or pulmonary stenosis, and sensorineural deafness.', r: ['Koplik spots'] }
];
function sSlug(name) { return String(name).replace(/\(.*?\)/g, '').replace(/['’]/g, '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, ''); }
let SIGN_ROWS_CACHE = null;
function signRows() {
  if (SIGN_ROWS_CACHE) return SIGN_ROWS_CACHE;
  const rows = SIGNS_A.map((s, i) => Object.assign({ name: s[0], disease: s[1], desc: s[2] }, SIGNS_AX[i]))
    .concat(SIGNS_B.map(s => Object.assign({ r: [] }, s)));
  rows.forEach((s, i) => { s.i = i; s.slug = sSlug(s.name); });
  SIGN_ROWS_CACHE = rows;
  return rows;
}
const LETTERS = ['A', 'B', 'C', 'D', 'E', 'F'];
function mcqHtml(q, opts, ans, expl) {
  return '<div class="item" style="cursor:default"><b>' + h(q) + '</b>' +
    '<ol type="A" style="margin:8px 0 6px 20px;padding:0">' + opts.map(o => '<li style="margin:3px 0">' + h(o) + '</li>').join('') + '</ol>' +
    '<details><summary style="cursor:pointer;font-weight:700;color:#A3405F">Show answer</summary><p><b>Correct answer: ' + LETTERS[ans] + '. ' + h(opts[ans]) + '</b></p>' + (expl ? '<p>' + h(expl) + '</p>' : '') + '</details></div>';
}
function seoNotFound(site, path, what) {
  return htmlResponse(shell(site, { title: 'Page not found | PPTFMGEHUB', desc: 'This page was not found.', path, noindex: true,
    body: '<h1>Page not found</h1><p class="lead">That ' + what + ' page does not exist or is not published.</p><p><a href="/sign">See all clinical signs</a> · <a href="/">Back to home</a></p>' }), 404);
}
// the practice question: the right condition plus 3 others that never mean the same disease
function signMcq(rows, s) {
  const pool = rows.filter(x => x.g !== s.g);
  const picked = [], seen = { [s.g]: 1 };
  for (let k = 0; k < pool.length * 2 && picked.length < 3; k++) {
    const x = pool[(s.i * 7 + k * 5) % pool.length];
    if (!seen[x.g] && picked.indexOf(x.disease) < 0) { seen[x.g] = 1; picked.push(x.disease); }
  }
  const pos = s.i % 4, opts = picked.slice(); opts.splice(pos, 0, s.disease);
  return { opts, ans: pos };
}
async function signIndexPage(env, url) {
  const site = siteOf(env, url);
  const rows = signRows();
  const subs = []; rows.forEach(s => { if (subs.indexOf(s.sub) < 0) subs.push(s.sub); });
  const body = '<div class="crumbs"><a href="/">Home</a> › Clinical signs</div><h1>Clinical signs for FMGE</h1>' +
    '<p class="lead">' + rows.length + ' classic named signs with the condition they point to, how each is elicited and a quick exam pearl. Open any sign for a one-minute revision and a practice question.</p>' +
    subs.map(sub => '<h2>' + h(sub) + '</h2>' + rows.filter(s => s.sub === sub).map(s => '<a class="item" href="/sign/' + s.slug + '"><b>' + h(s.name) + '</b><span class="s">' + h(s.disease) + '</span></a>').join('')).join('') + tipsCta();
  return htmlResponse(shell(site, { title: 'Clinical signs for FMGE: quick revision | PPTFMGEHUB',
    desc: 'Classic clinical signs for FMGE with the condition, how to elicit each sign and an exam pearl. Quick one-minute revision pages with a practice question.',
    path: '/sign', body, ld: [crumbLd(site, [['Home', '/'], ['Clinical signs', '/sign']]),
      { '@context': 'https://schema.org', '@type': 'ItemList', itemListElement: rows.map((s, i) => ({ '@type': 'ListItem', position: i + 1, url: site + '/sign/' + s.slug, name: s.name })) }] }));
}
async function signPage(env, url, slug) {
  const site = siteOf(env, url);
  const rows = signRows(), s = rows.find(x => x.slug === slug);
  if (!s) return seoNotFound(site, '/sign', 'sign');
  const path = '/sign/' + s.slug, mq = signMcq(rows, s);
  const rel = (s.r || []).map(n => rows.find(x => x.name === n)).filter(Boolean);
  const prev = rows[(s.i + rows.length - 1) % rows.length], next = rows[(s.i + 1) % rows.length];
  const body = '<div class="crumbs"><a href="/">Home</a> › <a href="/sign">Clinical signs</a> › ' + h(s.name) + '</div>' +
    '<span class="pill g">Clinical sign</span><span class="meta">' + h(s.sub) + '</span>' +
    '<h1>' + h(s.name) + '</h1><p class="lead">' + h(s.name) + ' is a classic finding seen in ' + h(s.disease) + '.</p>' +
    '<div class="body"><h2>What it means</h2><p>' + h(s.desc) + '</p>' +
    '<h2>How it is elicited or recognised</h2><p>' + h(s.how) + '</p></div>' +
    '<div class="src" style="border-left-color:#F2A0B5"><b>FMGE pearl:</b> ' + h(s.pearl) + '</div>' +
    '<div class="body"><h2>Quick answers</h2><p><b>What is the ' + h(s.name) + '?</b><br>' + h(s.desc) + '</p>' +
    '<p><b>Which condition is the ' + h(s.name) + ' linked to?</b><br>' + h(s.disease) + '.</p></div>' +
    (rel.length ? '<h2>Related signs</h2>' + rel.map(x => '<a class="item" href="/sign/' + x.slug + '"><b>' + h(x.name) + '</b><span class="s">' + h(x.disease) + '</span></a>').join('') : '') +
    '<h2>Practice question</h2>' + mcqHtml('Which condition is classically associated with the ' + s.name + '?', mq.opts, mq.ans, s.name + ': ' + s.desc) +
    '<p class="meta"><a href="/sign/' + prev.slug + '">← ' + h(prev.name) + '</a> · <a href="/sign">All signs</a> · <a href="/sign/' + next.slug + '">' + h(next.name) + ' →</a></p>' +
    '<p class="note">For exam revision only. Please cross-check with standard textbooks.</p>' + tipsCta();
  return htmlResponse(shell(site, { title: clip(s.name + ': meaning and FMGE pearl', 60) + ' | PPTFMGEHUB', desc: clip(s.name + ': ' + s.desc + ' Seen in ' + s.disease + '.', 160), path, body,
    ld: [crumbLd(site, [['Home', '/'], ['Clinical signs', '/sign'], [s.name, path]]),
      { '@context': 'https://schema.org', '@type': 'FAQPage', mainEntity: [
        { '@type': 'Question', name: 'What is the ' + s.name + '?', acceptedAnswer: { '@type': 'Answer', text: s.desc } },
        { '@type': 'Question', name: 'Which condition is the ' + s.name + ' linked to?', acceptedAnswer: { '@type': 'Answer', text: s.disease + '.' } }] }] }));
}

async function handlePublic(request, env, url) {
  const p = url.pathname;
  if (p.length > 1 && p.endsWith('/')) return Response.redirect(url.origin + p.replace(/\/+$/, '') + url.search, 301);
  if (p === '/robots.txt') return robotsTxt(env, url);
  const site = siteOf(env, url);
  try {
    if (p.startsWith('/dp/')) return await handleDropPreview(env, p.slice(4));
    if (p === '/drops') return await cachedPage(request, FRESH_SECONDS, () => dropsHubPage(env, url));
    const dm = /^\/drops\/([a-z0-9-]{3,80})$/.exec(p);
    if (dm) return await cachedPage(request, FRESH_SECONDS, () => dropPage(env, url, dm[1]));
    if (p.startsWith('/drops/')) return dropNotFound(site);
    if (p === '/sitemap.xml') return await cachedPage(request, FRESH_SECONDS, () => sitemapXml(env, url));
    if (p === '/api/news') return await cachedPage(request, 60, () => latestJson(env, url));
    if (POLICIES[p]) return await cachedPage(request, 3600, () => policyPage(env, url, p));
    if (!site.soon) {
      if (p === '/calculators') return await cachedPage(request, 3600, () => calcIndexPage(env, url));
      const km = /^\/calculators\/([a-z0-9-]{3,80})$/.exec(p);
      if (km) return await cachedPage(request, 600, () => calcPage(env, url, km[1]));
      if (p.startsWith('/calculators/')) return calcNotFound(site);
      if (p === '/sign') return await cachedPage(request, 3600, () => signIndexPage(env, url));
      const sgm = /^\/sign\/([a-z0-9-]{3,80})$/.exec(p);
      if (sgm) return await cachedPage(request, 3600, () => signPage(env, url, sgm[1]));
      if (p.startsWith('/sign/')) return seoNotFound(site, '/sign', 'sign');
    }
    if (p === '/api/study-tips') return await cachedPage(request, 60, () => tipsLatestJson(env, url));
    if (p === '/study-tips') return await cachedPage(request, FRESH_SECONDS, () => tipsListPage(env, url));
    const tm = /^\/study-tips\/([a-z0-9-]{3,80})$/.exec(p);
    if (tm) return await cachedPage(request, FRESH_SECONDS, () => tipPage(env, url, tm[1]));
    if (p.startsWith('/study-tips/')) return tipNotFound(site);
  } catch (e) {
    console.error('News page failed', e);
    await tgAlert(env, 'public-pages', 'The public pages (/study-tips) could not load from the database: ' + String(e && e.message).slice(0, 120));
    return htmlResponse(shell(site, { title: 'Temporarily unavailable | PPTFMGEHUB', desc: 'Please try again in a moment.', path: '/study-tips', noindex: true,
      body: '<h1>Temporarily unavailable</h1><p class="lead">Updates could not be loaded just now. Please try again in a minute.</p><p><a href="/">Back to home</a></p>' }), 503);
  }
  return null;
}


// ---------- Alerts to the admin on Telegram when something breaks ----------
const alertSeen = new Map();   // key -> time, so the same problem is not repeated for a while
async function tgAlert(env, key, text, gapMs) {
  try {
    if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return false;
    const gap = gapMs === undefined ? 30 * 60 * 1000 : gapMs;
    if (Date.now() - (alertSeen.get(key) || 0) < gap) return false;
    alertSeen.set(key, Date.now()); trimMap(alertSeen, 200);
    const site = String(env.SITE_URL || '').replace(/\/$/, '');
    return await tgSend(env, env.TELEGRAM_CHAT_ID, '\u26A0\uFE0F PPTFMGEHUB problem\n' + text, site ? site + '/admin.html' : '', 'Open admin panel');
  } catch (e) { return false; }
}

// The website tells us when something failed for a student (payment not saved, library not loading).
const PROBLEM_LABELS = {
  'payment-save': 'A student could not save a payment',
  'library-load': 'A paid member\'s library did not load',
  'attempt-save': 'A test result could not be saved',
  'other': 'The website reported a problem'
};
const problemByUser = new Map();   // email -> times, per hour
let problemGlobal = [];
async function handleReportProblem(request, env) {
  const user = await requireUser(request, env);
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return json({ ok: true, skipped: true });
  let body = {}; try { body = await request.json(); } catch (e) {}
  const kind = PROBLEM_LABELS[body.kind] ? body.kind : 'other';
  const now = Date.now(), hour = 3600000;
  const mine = (problemByUser.get(user.email) || []).filter(t => now - t < hour);
  problemGlobal = problemGlobal.filter(t => now - t < hour);
  if (mine.length >= 3 || problemGlobal.length >= 20) return json({ ok: true, skipped: true });
  mine.push(now); problemGlobal.push(now); problemByUser.set(user.email, mine); trimMap(problemByUser, 500);
  const detail = String(body.detail || '').replace(/[\r\n]+/g, ' ').slice(0, 200);
  const sent = await tgSend(env, env.TELEGRAM_CHAT_ID, '\u26A0\uFE0F PPTFMGEHUB problem\n' + PROBLEM_LABELS[kind] + '\nStudent: ' + user.email + (detail ? '\nDetail: ' + detail : ''), String(env.SITE_URL || '').replace(/\/$/, '') + '/admin.html', 'Open admin panel').catch(() => false);
  return json({ ok: true, sent: !!sent });
}

// Every 10 minutes: is the database reachable, is the file storage working? Alert after two failures in a row.
async function runHealth(env) {
  const checks = { firestore: false, r2: false };
  try {
    const r = await fetch('https://firestore.googleapis.com/v1/projects/' + env.PROJECT_ID + '/databases/(default)/documents/config/pricing');
    checks.firestore = r.status === 200 || r.status === 404;
  } catch (e) {}
  let prev = { fails: {}, alerted: {} };
  try { const o = await env.FILES.get('system/health.json'); if (o) prev = JSON.parse(await o.text()); checks.r2 = true; } catch (e) {}
  if (!checks.r2) { try { await env.FILES.list({ limit: 1 }); checks.r2 = true; } catch (e) {} }
  const next = { fails: {}, alerted: {}, at: Date.now() };
  const names = { firestore: 'The database (Firestore) is not reachable from the website', r2: 'The private file storage (R2) is not working' };
  for (const k of Object.keys(checks)) {
    const fails = checks[k] ? 0 : ((prev.fails && prev.fails[k]) || 0) + 1;
    next.fails[k] = fails;
    const wasAlerted = !!(prev.alerted && prev.alerted[k]);
    if (fails >= 2 && !wasAlerted) { await tgAlert(env, 'health:' + k, names[k] + '. Students may not be able to use the website.', 0); next.alerted[k] = true; }
    else if (fails >= 2) next.alerted[k] = true;
    else if (checks[k] && wasAlerted) await tgAlert(env, 'health-ok:' + k, 'Recovered: ' + names[k].replace('is not', 'was not').replace(' not ', ' not ') + ', but it is working again.', 0);
  }
  try { await env.FILES.put('system/health.json', JSON.stringify(next), { httpMetadata: { contentType: 'application/json' } }); } catch (e) {}
  return checks;
}

// Admin: which settings are in place, plus a test message to Telegram
async function handleAdminHealth(request, env, url) {
  const user = await requireUser(request, env);
  if (!user.isAdmin) throw new HttpError(403, 'Admin only');
  if (request.method === 'POST') {
    if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return json({ ok: false, reason: 'Telegram is not set up: add TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID.' });
    const ok = await tgSend(env, env.TELEGRAM_CHAT_ID, '\u2705 Test alert from PPTFMGEHUB. Alerts to this chat are working.', String(env.SITE_URL || '').replace(/\/$/, '') + '/admin.html', 'Open admin panel');
    return json({ ok, reason: ok ? '' : 'Telegram refused the message. Check the bot token and that the bot can write to the chat.' });
  }
  let r2 = false; try { await env.FILES.list({ limit: 1 }); r2 = true; } catch (e) {}
  let fire = false;
  try { const r = await fetch('https://firestore.googleapis.com/v1/projects/' + env.PROJECT_ID + '/databases/(default)/documents/config/pricing'); fire = r.status === 200 || r.status === 404; } catch (e) {}
  let health = null; try { const o = await env.FILES.get('system/health.json'); if (o) health = JSON.parse(await o.text()); } catch (e) {}
  const set = (k) => !!env[k];
  return json({
    ok: true, r2, firestore: fire,
    secrets: { TELEGRAM_BOT_TOKEN: set('TELEGRAM_BOT_TOKEN'), TELEGRAM_CHAT_ID: set('TELEGRAM_CHAT_ID'), TG_CHAT_PREMIUM: set('TG_CHAT_PREMIUM'), TG_CHAT_INICET: set('TG_CHAT_INICET'), TG_CHAT_DISCUSS: set('TG_CHAT_DISCUSS'), TELEGRAM_ANNOUNCE_CHAT_ID: set('TELEGRAM_ANNOUNCE_CHAT_ID') },
    vars: { SITE_URL: set('SITE_URL'), ADMIN_EMAIL: set('ADMIN_EMAIL'), PROJECT_ID: set('PROJECT_ID') },
    cronLastRun: health && health.at ? health.at : 0,
    comingSoon: isOn(env.COMING_SOON), previewKey: !!(env.PREVIEW_KEY && String(env.PREVIEW_KEY).length >= 6)
  });
}

// ---------- Backups kept in the private file storage ----------
const BACKUP_KEEP = 12, BACKUP_MAX_BYTES = 40 * 1024 * 1024;
async function handleBackup(request, env, url) {
  const user = await requireUser(request, env);
  if (!user.isAdmin) throw new HttpError(403, 'Admin only');
  const reqKey = url.searchParams.get('key');
  const okKey = (k) => /^backups\/pptfmgehub-backup-\d{8}-\d{6}\.json$/.test(String(k || ''));
  if (request.method === 'POST') {
    const text = await request.text();
    if (!text || text.length > BACKUP_MAX_BYTES) throw new HttpError(413, 'The backup is empty or too large');
    let data; try { data = JSON.parse(text); } catch (e) { throw new HttpError(400, 'Not a valid backup'); }
    if (!data || data.app !== 'pptfmgehub' || !data.collections || typeof data.collections !== 'object') throw new HttpError(400, 'Not a PPTFMGEHUB backup');
    const d = new Date(), z = (n, l) => String(n).padStart(l || 2, '0');
    const key = 'backups/pptfmgehub-backup-' + d.getUTCFullYear() + z(d.getUTCMonth() + 1) + z(d.getUTCDate()) + '-' + z(d.getUTCHours()) + z(d.getUTCMinutes()) + z(d.getUTCSeconds()) + '.json';
    await env.FILES.put(key, text, { httpMetadata: { contentType: 'application/json' } });
    const all = (await env.FILES.list({ prefix: 'backups/', limit: 200 })).objects.map(o => o.key).filter(okKey).sort().reverse();
    for (const old of all.slice(BACKUP_KEEP)) await env.FILES.delete(old);
    return json({ ok: true, key, size: text.length, kept: Math.min(all.length, BACKUP_KEEP) });
  }
  if (request.method === 'DELETE') {
    if (!okKey(reqKey)) throw new HttpError(400, 'Invalid backup name');
    await env.FILES.delete(reqKey);
    return json({ ok: true });
  }
  if (reqKey) {
    if (!okKey(reqKey)) throw new HttpError(400, 'Invalid backup name');
    const o = await env.FILES.get(reqKey);
    if (!o) throw new HttpError(404, 'Backup not found');
    return new Response(o.body, { headers: { 'Content-Type': 'application/json', 'Content-Disposition': 'attachment; filename="' + reqKey.split('/').pop() + '"', 'Cache-Control': 'private, no-store' } });
  }
  const list = (await env.FILES.list({ prefix: 'backups/', limit: 200 })).objects.filter(o => okKey(o.key)).map(o => ({ key: o.key, size: o.size, uploaded: o.uploaded ? new Date(o.uploaded).getTime() : 0 }));
  list.sort((a, b) => (a.key < b.key ? 1 : -1));
  return json({ ok: true, backups: list });
}

// ---------- Telegram helpers ----------
async function tgCall(env, method, payload) {
  const res = await fetch('https://api.telegram.org/bot' + env.TELEGRAM_BOT_TOKEN + '/' + method, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload)
  });
  let data = null;
  try { data = await res.json(); } catch (e) {}
  return { ok: res.ok && !!(data && data.ok !== false), data };
}
async function tgSend(env, chatId, text, url, label) {
  const body = { chat_id: chatId, text: String(text).slice(0, 4000), disable_web_page_preview: true };
  if (url) body.reply_markup = { inline_keyboard: [[{ text: label || 'Open', url }]] };
  return (await tgCall(env, 'sendMessage', body)).ok;
}
async function requireMember(request, env) {
  const user = await requireUser(request, env);
  if (!user.isAdmin) {
    const st = await memberStatus(user, env);
    if (st === 'expired') throw new HttpError(403, 'Your membership has ended. Renew to continue.', 'expired');
    if (st !== 'active') throw new HttpError(403, 'Premium members only', 'members');
    if (!(await deviceAllowed(user, request.headers.get('X-Device-Id'), env))) throw new HttpError(403, 'This device is not registered for your account.', 'device');
  }
  return user;
}

// ---------- Real Test (GT): the server keeps the clock of each group ----------
// One small file per member and test in R2: when each group was started and ended, by the SERVER clock.
// Clearing the browser or changing the phone clock cannot restart a group or give extra time.
async function handleGtSession(request, env) {
  const user = await requireMember(request, env);
  let body = null;
  try { body = await request.json(); } catch (e) { throw new HttpError(400, 'Bad request'); }
  const testId = String((body && body.testId) || '');
  const action = String((body && body.action) || 'get');
  if (!/^[A-Za-z0-9_-]{4,64}$/.test(testId)) throw new HttpError(400, 'Bad test');
  if (['get', 'start', 'end', 'finish', 'reset'].indexOf(action) < 0) throw new HttpError(400, 'Bad action');

  // the test must really be a Real Test (read with the member's own sign-in, so the rules apply)
  const res = await fsDoc(env, 'tests/' + encodeURIComponent(testId), user);
  if (res.status !== 200) throw new HttpError(404, 'Test not found');
  const f = ((await res.json()).fields) || {};
  const num = (x) => Number(x && (x.integerValue || x.doubleValue)) || 0;
  const size = num(f.blockSize), mins = num(f.blockMinutes), count = num(f.count);
  if (!(f.gt && f.gt.booleanValue === true) || size < 1 || mins < 1 || count < 1) throw new HttpError(400, 'Not a Real Test');
  const blocks = Math.ceil(count / size), dur = mins * 60000;

  const key = 'gt-sessions/' + user.email + '/' + testId + '.json';
  const now = Date.now();
  let st = null;
  const obj = await env.FILES.get(key);
  if (obj) { try { st = JSON.parse(await obj.text()); } catch (e) { st = null; } }
  const fresh = () => ({ runId: randomId(), blocks, starts: new Array(blocks).fill(0), ends: new Array(blocks).fill(0), finished: false });
  let dirty = false;
  if (!st || st.blocks !== blocks || !Array.isArray(st.starts) || st.starts.length !== blocks || !Array.isArray(st.ends)) { st = fresh(); dirty = true; }
  const over = (j) => st.ends[j] > 0 || (st.starts[j] > 0 && now >= st.starts[j] + dur);
  const closeAt = (j) => { if (st.starts[j] > 0 && !(st.ends[j] > 0)) { st.ends[j] = Math.min(now, st.starts[j] + dur); dirty = true; } };

  if (action === 'start') {
    const k = Number(body.block);
    if (!Number.isInteger(k) || k < 0 || k >= blocks) throw new HttpError(400, 'Bad group');
    if (st.finished) throw new HttpError(409, 'This Real Test is finished.', 'finished');
    if (!(st.starts[k] > 0)) {
      if (k > 0 && !(st.starts[k - 1] > 0)) throw new HttpError(409, 'Groups open one after the other.', 'order');
      for (let j = 0; j < k; j++) closeAt(j);          // starting the next group ends the earlier ones
      st.starts[k] = now; dirty = true;
    }
  } else if (action === 'end') {
    const k = Number(body.block);
    if (!Number.isInteger(k) || k < 0 || k >= blocks) throw new HttpError(400, 'Bad group');
    closeAt(k);
  } else if (action === 'finish') {
    for (let j = 0; j < blocks; j++) closeAt(j);
    if (!st.finished) { st.finished = true; dirty = true; }
  } else if (action === 'reset') {
    const idle = !st.starts.some(x => x > 0);
    let all = true; for (let j = 0; j < blocks; j++) if (!over(j)) all = false;
    if (!(st.finished || idle || all)) throw new HttpError(409, 'Your last group is still running. Try again when its time is over.', 'running');
    st = fresh(); dirty = true;
  }
  if (!st.finished) { let all = true; for (let j = 0; j < blocks; j++) if (!over(j)) all = false; if (all && st.starts.some(x => x > 0)) { st.finished = true; dirty = true; } }
  if (dirty) await env.FILES.put(key, JSON.stringify(st), { httpMetadata: { contentType: 'application/json' } });
  return json({ ok: true, now, runId: st.runId, blocks, minutes: mins, starts: st.starts, ends: st.ends, ended: st.starts.map((x, j) => over(j)), finished: !!st.finished });
}

// ---------- New-content announcements (scheduled) ----------
// The admin panel queues a post; a cron job sends it to the Telegram channel when its time comes.
// Needs the secret TELEGRAM_ANNOUNCE_CHAT_ID (the bot must be an admin of that channel).
const MAX_ANNOUNCE_AGE = 7 * 86400000;

async function handleAnnounce(request, env) {
  const user = await requireUser(request, env);
  if (!user.isAdmin) throw new HttpError(403, 'Admin only');
  let body = null;
  try { body = await request.json(); } catch (e) { throw new HttpError(400, 'Bad request'); }
  const items = (Array.isArray(body && body.items) ? body.items : []).slice(0, 100).map(x => ({
    title: String((x && x.title) || '').slice(0, 120), subject: String((x && x.subject) || '').slice(0, 40), tab: String((x && x.tab) || '').slice(0, 40)
  })).filter(x => x.title);
  if (!items.length) throw new HttpError(400, 'Nothing to announce');
  let at = Number(body.at) || Date.now();
  at = Math.min(Math.max(at, Date.now() - 60000), Date.now() + 90 * 86400000);
  const key = 'announce-queue/' + String(Math.floor(at)).padStart(14, '0') + '-' + randomId() + '.json';
  await env.FILES.put(key, JSON.stringify({ at, items }), { httpMetadata: { contentType: 'application/json' } });
  return json({ ok: true, queued: items.length, configured: !!(env.TELEGRAM_BOT_TOKEN && env.TELEGRAM_ANNOUNCE_CHAT_ID) });
}

function buildAnnouncement(items, site) {
  const groups = new Map();
  items.forEach(x => { const k = (x.subject || 'General') + ' · ' + (x.tab || 'Update'); if (!groups.has(k)) groups.set(k, []); groups.get(k).push(x.title); });
  let t = 'New on PPTFMGEHUB\n';
  groups.forEach((titles, k) => {
    t += '\n' + k + ': ' + titles.length + ' new\n';
    const shown = titles.slice(0, 3).join(', ');
    t += shown + (titles.length > 3 ? ' and ' + (titles.length - 3) + ' more' : '') + '\n';
  });
  return t + '\nOpen your library: ' + site;
}

async function runAnnouncements(env) {
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_ANNOUNCE_CHAT_ID) return { sent: 0, reason: 'not configured' };
  const site = String(env.SITE_URL || '').replace(/\/$/, '') || 'https://pptfmgehub.com';
  const list = await env.FILES.list({ prefix: 'announce-queue/', limit: 50 });
  let sent = 0;
  for (const obj of list.objects) {
    const m = /announce-queue\/(\d{14})-/.exec(obj.key);
    if (!m) continue;
    const at = Number(m[1]);
    if (at > Date.now()) continue;
    try {
      const o = await env.FILES.get(obj.key);
      if (!o) continue;
      const data = JSON.parse(await o.text());
      const ok = await tgSend(env, env.TELEGRAM_ANNOUNCE_CHAT_ID, buildAnnouncement(data.items || [], site), site, 'Open the library');
      if (ok) { await env.FILES.delete(obj.key); sent++; }
      else if (Date.now() - at > MAX_ANNOUNCE_AGE) await env.FILES.delete(obj.key);   // give up after a week
    } catch (e) { console.error('Announcement failed', e); }
  }
  return { sent };
}

// ---------- One-time Telegram invite links for members ----------
// Needs TELEGRAM_BOT_TOKEN plus at least one of TG_CHAT_PREMIUM, TG_CHAT_INICET, TG_CHAT_DISCUSS
// (the bot must be an admin with the right to invite users in each of them).
const TG_ISSUES_MAX = 2, TG_ISSUES_WINDOW = 30 * 86400000, TG_LINK_LIFE = 2 * 86400;

async function handleTelegramLinks(request, env, url) {
  const user = await requireMember(request, env);
  const chats = [['Premium channel', env.TG_CHAT_PREMIUM], ['INICET bonus channel', env.TG_CHAT_INICET], ['Discussion group', env.TG_CHAT_DISCUSS]].filter(x => x[1]);

  if (request.method === 'DELETE') {                  // admin: let a member get fresh links
    if (!user.isAdmin) throw new HttpError(403, 'Admin only');
    const email = String(url.searchParams.get('email') || '').toLowerCase();
    if (!/^[^@\s]+@[^@\s]+$/.test(email)) throw new HttpError(400, 'Invalid email');
    await env.FILES.delete('tg-invites/' + email + '.json');
    return json({ ok: true });
  }
  if (!env.TELEGRAM_BOT_TOKEN || !chats.length) return json({ ok: false, reason: 'not configured' });

  const key = 'tg-invites/' + user.email + '.json';
  let issued = [];
  try { const o = await env.FILES.get(key); if (o) issued = (JSON.parse(await o.text()).issued || []).filter(t => Date.now() - t < TG_ISSUES_WINDOW); } catch (e) {}
  if (url.searchParams.get('check')) {                // only tells the site whether to show the button
    return json({ ok: true, configured: true, remaining: user.isAdmin ? TG_ISSUES_MAX : Math.max(0, TG_ISSUES_MAX - issued.length), next: issued.length ? Math.min.apply(null, issued) + TG_ISSUES_WINDOW : 0 });
  }
  if (!user.isAdmin && issued.length >= TG_ISSUES_MAX) return json({ ok: false, reason: 'limit', next: Math.min.apply(null, issued) + TG_ISSUES_WINDOW });

  const links = [];
  for (const c of chats) {
    const r = await tgCall(env, 'createChatInviteLink', { chat_id: c[1], name: ('web ' + user.email).slice(0, 32), expire_date: Math.floor(Date.now() / 1000) + TG_LINK_LIFE, member_limit: 1 });
    if (r.ok && r.data && r.data.result && r.data.result.invite_link) links.push({ label: c[0], url: r.data.result.invite_link });
    else console.error('Invite link failed for', c[0]);
  }
  if (!links.length) throw new HttpError(502, 'Could not create the links. Please message us.');
  issued.push(Date.now());
  await env.FILES.put(key, JSON.stringify({ issued }), { httpMetadata: { contentType: 'application/json' } });
  return json({ ok: true, links, remaining: Math.max(0, TG_ISSUES_MAX - issued.length), hours: TG_LINK_LIFE / 3600 });
}

// ---------- Alert for a new mistake report ----------
const notifiedReport = new Map();
const lastReport = new Map();
async function handleNotifyReport(request, env, url) {
  const user = await requireUser(request, env);
  let body = null;
  try { body = await request.json(); } catch (e) { throw new HttpError(400, 'Bad request'); }
  const id = String((body && body.id) || '');
  if (!/^[A-Za-z0-9]{10,40}$/.test(id)) throw new HttpError(400, 'Invalid report');
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return json({ ok: false, reason: 'not configured' });
  if (notifiedReport.has(id)) return json({ ok: true, duplicate: true });

  const res = await fetch('https://firestore.googleapis.com/v1/projects/' + env.PROJECT_ID + '/databases/(default)/documents/reports/' + id, { headers: { Authorization: 'Bearer ' + user.token } });
  if (res.status !== 200) throw new HttpError(404, 'Report not found');
  const f = (await res.json()).fields || {};
  const val = (k) => (f[k] && f[k].stringValue !== undefined ? f[k].stringValue : f[k] && f[k].integerValue !== undefined ? f[k].integerValue : '');
  if (String(val('email')).toLowerCase() !== user.email) throw new HttpError(403, 'Not allowed');

  const last = lastReport.get(user.email);
  if (last && Date.now() - last < 8000) throw new HttpError(429, 'Please wait a moment');

  const what = val('kind') === 'resource' ? 'File: ' + val('title') + (val('page') ? ', page ' + val('page') : '') : 'Test: ' + val('title') + ', question ' + val('questionNo');
  const text = 'Mistake report\n\n' + what + '\nFrom: ' + user.email + '\n\n' + String(val('message')).slice(0, 400) + '\n\nOpen Admin → Reports to fix it.';
  notifiedReport.set(id, Date.now()); trimMap(notifiedReport, 500);
  lastReport.set(user.email, Date.now()); trimMap(lastReport, 500);
  const ok = await tgSend(env, env.TELEGRAM_CHAT_ID, text, url.origin + '/admin.html', 'Open admin panel');
  if (!ok) { notifiedReport.delete(id); throw new HttpError(502, 'Could not send the alert'); }
  return json({ ok: true });
}


// ---------- Home page sample cards (public: only the few cards the admin picked in Firestore sample/cards) ----------
const sampleCardsCache = { at: 0, keys: [] };
async function sampleCardKeys(env) {
  if (Date.now() - sampleCardsCache.at < 60 * 1000) return sampleCardsCache.keys;
  const res = await fetch('https://firestore.googleapis.com/v1/projects/' + env.PROJECT_ID + '/databases/(default)/documents/sample/cards');
  let keys = [];
  if (res.status === 200) {
    const f = ((await res.json()).fields) || {};
    const vals = (f.cards && f.cards.arrayValue && f.cards.arrayValue.values) || [];
    keys = vals.slice(0, 5).map(v => { const m = (v.mapValue && v.mapValue.fields) || {}; return (m.key && m.key.stringValue) || ''; });
  } else if (res.status !== 404) throw new HttpError(502, 'Could not read the sample cards');
  sampleCardsCache.at = Date.now(); sampleCardsCache.keys = keys;
  return keys;
}
async function handleSampleCard(env, url) {
  const i = parseInt(url.searchParams.get('i') || '', 10);
  if (!(i >= 0 && i < 5)) throw new HttpError(404, 'Not found');
  const key = (await sampleCardKeys(env))[i];
  const ext = key ? key.split('.').pop() : '';
  if (!key || RESERVED_PREFIXES.some(p => key.indexOf(p) === 0) || ['png', 'jpg', 'jpeg', 'webp'].indexOf(ext) === -1) throw new HttpError(404, 'Not found');
  const obj = await env.FILES.get(cleanKey(key));
  if (!obj) throw new HttpError(404, 'Not found');
  return new Response(obj.body, { headers: { 'Content-Type': MIME[ext], 'Cache-Control': 'public, max-age=300', 'X-Content-Type-Options': 'nosniff' } });
}

// ---------- Visitor stats: anonymous counts for the free sample and Daily Diagnosis ----------
// No names, emails or devices. Counts only, kept for 90 days in one small file.
const STAT_KEY = 'system/stats.json';
const statByIp = new Map(); let statGlobal = [];
function istDate(ms) { return new Date(ms + 19800000).toISOString().slice(0, 10); }
async function handleStat(request, env) {
  const ok = json({ ok: true });
  const ip = request.headers.get('CF-Connecting-IP') || 'x', now = Date.now(), hour = 3600000;
  const mine = (statByIp.get(ip) || []).filter(t => now - t < hour);
  statGlobal = statGlobal.filter(t => now - t < hour);
  if (mine.length >= 30 || statGlobal.length >= 3000) return ok;      // quietly ignore floods
  mine.push(now); statGlobal.push(now); statByIp.set(ip, mine); trimMap(statByIp, 500);
  let b; try { const txt = await request.text(); if (txt.length > 300) return ok; b = JSON.parse(txt); } catch (e) { return ok; }
  if (!b || typeof b !== 'object') return ok;
  const int = (v, lo, hi) => { v = Number(v); return Number.isInteger(v) && v >= lo && v <= hi ? v : null; };
  let st = { days: {}, puz: {} };
  try { const o = await env.FILES.get(STAT_KEY); if (o) st = JSON.parse(await o.text()); } catch (e) {}
  st.days = st.days || {}; st.puz = st.puz || {};
  const day = istDate(now);
  const d = st.days[day] = st.days[day] || { ss: 0, sd: 0, sc: 0, sn: 0, sg: 0, dq: 0, dw: 0, dc: [0, 0, 0, 0, 0, 0, 0] };
  const kk = (b.k === 's' || b.k === 'd') ? b.k : null;
  const kd = () => { d.k = d.k || {}; return d.k[kk] = d.k[kk] || { u: 0, t: 0, f: 0, c: 0, n: 0, g: 0 }; };
  if (b.e === 'ss') { d.ss++; if (kk) kd().u++; }
  else if (b.e === 'pt') { if (!kk) return ok; kd().t++; }
  else if (b.e === 'sd') {
    const n = int(b.n, 1, 50), c = int(b.c, 0, 50);
    if (n === null || c === null || c > n) return ok;
    d.sd++; d.sc += c; d.sn += n; if (c * 100 >= n * 70) d.sg++;
    if (kk) { const x = kd(); x.f++; x.c += c; x.n += n; if (c * 100 >= n * 70) x.g++; }
  } else if (b.e === 'dq') {
    const w = int(b.w, 0, 1), g = int(b.g, 1, 6), p = int(b.p, 1, 9999);
    if (w === null || g === null || p === null) return ok;
    d.dq++; if (w) { d.dw++; d.dc[g]++; } else d.dc[0]++;     // dc[0] = not solved, dc[k] = solved with k clues
    const pz = st.puz[p] = st.puz[p] || { n: 0, w: 0 }; pz.n++; if (w) pz.w++;
  } else if (b.e === 'ft' || b.e === 'ff') {
    // free tools: ft = one open (u:1 when it is this phone's first open today), ff = finished (Daily Match, with seconds)
    const n = ['mt', 'sg', 'pdf', 'tp'].indexOf(b.n) > -1 ? b.n : null;
    if (!n) return ok;
    d.f = d.f || {};
    const x = d.f[n] = d.f[n] || { u: 0, t: 0, f: 0, s: 0 };
    if (b.e === 'ft') { x.t++; if (b.u === 1) x.u++; }
    else { const s = int(Math.round(Number(b.s)), 1, 999); if (s === null) return ok; x.f++; x.s += s; }
  } else if (b.e === 'sv' || b.e === 'si') {
    // traffic sources: sv = a visit that arrived with ?src=label, si = that visitor then signed in with Gmail
    const lab = /^[a-z0-9-]{2,40}$/.test(String(b.s)) ? String(b.s) : null;
    if (!lab) return ok;
    d.src = d.src || {};
    if (!d.src[lab] && Object.keys(d.src).length >= 40) return ok;
    const x = d.src[lab] = d.src[lab] || { v: 0, i: 0 };
    if (b.e === 'sv') x.v++; else x.i++;
  } else return ok;
  const keys = Object.keys(st.days).sort(); while (keys.length > 90) delete st.days[keys.shift()];
  const pk = Object.keys(st.puz).map(Number).sort((x, y) => x - y); while (pk.length > 400) delete st.puz[pk.shift()];
  await env.FILES.put(STAT_KEY, JSON.stringify(st), { httpMetadata: { contentType: 'application/json' } });
  return ok;
}
async function handleStats(request, env) {
  const user = await requireUser(request, env);
  if (!user.isAdmin) throw new HttpError(403, 'Admin only');
  let st = { days: {}, puz: {} };
  try { const o = await env.FILES.get(STAT_KEY); if (o) st = JSON.parse(await o.text()); } catch (e) {}
  return json(st);
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    // Google sign-in on iPhone/iPad: serve Firebase's sign-in helper pages from our own domain.
    if (url.pathname.startsWith('/__/auth/') || url.pathname.startsWith('/__/firebase/')) {
      const t = new URL(request.url); t.protocol = 'https:'; t.hostname = 'pptfmgehub.firebaseapp.com'; t.port = '';
      return fetch(new Request(t.toString(), request));
    }
    if (request.method === 'GET' || request.method === 'HEAD') {
      if (isOn(env.COMING_SOON)) {
        const pv = await previewParam(env, url);
        if (pv) return pv;
        if (await hasPreview(request, env)) {            // you, previewing: the whole real website, never cached for others
          env = Object.assign({}, env, { COMING_SOON: '0' });
          request = new Request(request); request.__preview = true;
        } else {
          const hidden = soonRoute(request, env, url);
          if (hidden) return hidden;
        }
      }
      const pub = await handlePublic(request, env, url);
      if (pub) return pub;
    }
    try {
      if (url.pathname === '/api/stat' && request.method === 'POST') return await handleStat(request, env);
      if (url.pathname === '/api/free-file' && request.method === 'GET') return await handleFreeFile(request, env, url);
      if (url.pathname === '/api/free-card' && request.method === 'GET') return await handleFreeCard(request, env, url);
      if (url.pathname === '/api/stats' && request.method === 'GET') return await handleStats(request, env);
      if (url.pathname === '/api/sample-card' && request.method === 'GET') return await handleSampleCard(env, url);
      if (url.pathname === '/api/file' && request.method === 'GET') return await handleGet(request, env, url);
      if (url.pathname === '/api/file' && request.method === 'DELETE') return await handleDelete(request, env, url);
      if (url.pathname === '/api/upload' && request.method === 'PUT') return await handleUpload(request, env, url);
      if (url.pathname === '/api/notify-payment' && request.method === 'POST') return await handleNotify(request, env, url);
      if (url.pathname === '/api/notify-report' && request.method === 'POST') return await handleNotifyReport(request, env, url);
      if (url.pathname === '/api/announce' && request.method === 'POST') return await handleAnnounce(request, env);
      if (url.pathname === '/api/gt-session' && request.method === 'POST') return await handleGtSession(request, env);
      if (url.pathname === '/api/report-problem' && request.method === 'POST') return await handleReportProblem(request, env);
      if (url.pathname === '/api/admin-health' && (request.method === 'GET' || request.method === 'POST')) return await handleAdminHealth(request, env, url);
      if (url.pathname === '/api/backup' && ['GET', 'POST', 'DELETE'].indexOf(request.method) > -1) return await handleBackup(request, env, url);
      if (url.pathname === '/api/telegram-links' && (request.method === 'POST' || request.method === 'DELETE')) return await handleTelegramLinks(request, env, url);
      if (url.pathname.startsWith('/api/')) throw new HttpError(404, 'Not found');
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.message, code: e.code }, e.status);
      console.error('Worker error', e);
      const note = tgAlert(env, 'worker:' + url.pathname + ':' + String(e && e.message).slice(0, 40), 'Server error on ' + request.method + ' ' + url.pathname + '\n' + String(e && e.message).slice(0, 150));
      if (ctx && ctx.waitUntil) ctx.waitUntil(note); else await note;
      return json({ error: 'Server error' }, 500);
    }
    return env.ASSETS.fetch(request);
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(runAnnouncements(env).catch(e => { console.error('Cron failed', e); return tgAlert(env, 'cron-announce', 'The scheduled announcements job failed: ' + String(e && e.message).slice(0, 150)); }));
    ctx.waitUntil(runHealth(env).catch(e => console.error('Health check failed', e)));
  }
};
