// مخزن كتب نور على Cloudflare R2. كل حساب يوصل لكتبه بس، والحساب نفسه يتأكد منه Supabase.
// المجاني ١٠ جيجا، فنوقف الرفع قبلها (CAP) عشان ما تنحسب فلوس أبداً.
//   GET /list          كتبي وأحجامها     PUT /f/<ملف>  رفع     GET /f/<ملف>  تنزيل     DELETE /f/<ملف>  حذف
//   /s/<ملف> نفسها حق الكتب المشتركة: الكل يقراها، وصاحب البرنامج بس يرفعها ويحذفها
//   GET /box  قفل عام حق كلام الكتب     PUT /box  يفتح القفل حق الحسابات الموافق عليها بس
//   GET /bk  أيام نسخي الاحتياطية     PUT /bk/<يوم>  نسخة هالشهر (آخر ٤ بس)     GET /bk/<يوم>  تنزيلها
//   GET /push  المفتاح العام حق التنبيهات     PUT /push  أجهزة الشخص ومواعيده، ويرسلها المخزن بوقتها كل دقيقة
const FILE = /^\/([fs])\/([\w-]{1,64}(?:\.\d{1,3}-\d{1,3})?\.pdf)$/, ALL = 'shared/', seen = new Map();
const cfg = e => ({ cap: +e.CAP || 9.5e9, share: { owner: +e.OWNER || 2e9, member: +e.MEMBER || 5e8 }, max: 52428800 });
const J = (st, o, h) => new Response(st === 204 ? null : JSON.stringify(o), { status: st, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...h } }), no = (st, error) => J(st, { error });

// الي يفتح العنوان نفسه بالمتصفح
const HI = '<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta name="robots" content="noindex"><title>مخزن كتب نور</title><body style="margin:0;min-height:100vh;display:grid;place-items:center;background:#F4F0E7;color:#14294D;font:20px/1.8 system-ui;text-align:center"><div><b style="font-size:28px">مخزن كتب نور شغال ✓</b><br>انسخ عنوان هالصفحة وارسله بالمحادثة.</div>';
// الرمز يتأكد منه Supabase ويرجع لنا دور الشخص. الي ينتظر موافقة أو انشال ما يدخل
async function who(q, env) {
  const t = (q.headers.get('authorization') || '').replace(/^Bearer /, ''), p = t.split('.'); let c; try { c = JSON.parse(atob(p[1].replace(/-/g, '+').replace(/_/g, '/'))); } catch { return no(401, 'no-auth'); }
  if (p.length !== 3 || !/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(c.sub) || !(c.exp * 1000 > Date.now())) return no(401, 'no-auth');
  let w = seen.get(t); if (w && Date.now() - w.at < 300000) return w;
  const r = await fetch(env.SB_URL + '/rest/v1/rpc/my_role', { method: 'POST', headers: { apikey: env.SB_KEY, authorization: 'Bearer ' + t, 'content-type': 'application/json' }, body: '{}' });
  if (!r.ok) return r.status === 401 || r.status === 403 ? no(401, 'no-auth') : no(503, 'busy');
  const role = await r.json(); if (role !== 'owner' && role !== 'member') return no(403, 'pending');
  if (seen.size > 500) seen.clear(); seen.set(t, w = { id: c.sub, role, at: Date.now() }); return w;
}
async function each(env, prefix, f) { let cursor; do { const l = await env.BOOKS.list({ prefix, cursor }); for (const o of l.objects) f(o); cursor = l.truncated ? l.cursor : undefined; } while (cursor); }

// ---------- التنبيهات
// push/<حساب>/plan.json مواعيده، وpush/<حساب>/s/<جهاز>.json كل جهاز شغل فيه التنبيهات. sys/ مفاتيح المخزن وآخر دقيقة، وما يوصل لها أحد من برا
const enc = s => new TextEncoder().encode(s), b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''), un64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.byteLength, 0)); let i = 0; for (const x of a) { o.set(new Uint8Array(x), i); i += x.byteLength; } return o; }, C = crypto.subtle, EC = n => ({ name: n, namedCurve: 'P-256' });
// نرسل بس لخدمات التنبيه المعروفة: قوقل وأبل وموزيلا ومايكروسوفت
const GOOD = /^(fcm\.googleapis\.com|jmt17\.google\.com|([\w-]+\.)*push\.apple\.com|updates\.push\.services\.mozilla\.com|[\w-]+\.notify\.windows\.com)$/, good = u => { try { const x = new URL(u); return x.protocol === 'https:' && !x.port && u.length < 1000 && GOOD.test(x.hostname); } catch { return false; } };
// المفتاح ينولد بالمخزن نفسه أول مرة، فما في سر ينكتب بمكان
let keys; async function vapid(env) {
  if (keys) return keys; const K = 'sys/vapid.json'; let o = await env.BOOKS.get(K);
  if (!o) { const k = await C.generateKey(EC('ECDSA'), true, ['sign', 'verify']); await env.BOOKS.put(K, JSON.stringify({ pub: b64(await C.exportKey('raw', k.publicKey)), key: await C.exportKey('jwk', k.privateKey) }), { onlyIf: new Headers({ 'if-none-match': '*' }) }); o = await env.BOOKS.get(K); }
  const j = await o.json(); return keys = { pub: j.pub, key: await C.importKey('jwk', j.key, EC('ECDSA'), false, ['sign']), t: new Map() };
}
// كلام صفحات الكتب محطوط مع البرنامج مقفول، ومفتاحه مقفول بهالقفل. الخاص ينولد بالمخزن وما يطلع منه
let box; async function lock(env) {
  if (box) return box; const K = 'sys/box.json'; let o = await env.BOOKS.get(K);
  if (!o) { const k = await C.generateKey(EC('ECDH'), true, ['deriveBits']); await env.BOOKS.put(K, JSON.stringify({ pub: b64(await C.exportKey('raw', k.publicKey)), key: await C.exportKey('jwk', k.privateKey) }), { onlyIf: new Headers({ 'if-none-match': '*' }) }); o = await env.BOOKS.get(K); }
  const j = await o.json(); return box = { pub: j.pub, key: await C.importKey('jwk', j.key, EC('ECDH'), false, ['deriveBits']) };
}
async function unlock(q, env) {
  if (!(+q.headers.get('content-length') <= 2000)) return no(413, 'big'); const { e, iv, c } = await q.json().catch(() => ({})); try {
    const both = await C.deriveBits({ name: 'ECDH', public: await C.importKey('raw', un64(e), EC('ECDH'), false, []) }, (await lock(env)).key, 256), k = await C.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc('noor words') }, await C.importKey('raw', both, 'HKDF', false, ['deriveKey']), { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    return J(200, { k: b64(await C.decrypt({ name: 'AES-GCM', iv: un64(iv) }, k, un64(c))) });
  } catch { return no(400, 'key'); }
}
async function pass(k, aud, sub) {
  const now = Math.floor(Date.now() / 1000), h = k.t.get(aud); if (h && h.exp > now + 3600) return h.t; const exp = now + 43200, s = b64(enc('{"typ":"JWT","alg":"ES256"}')) + '.' + b64(enc(JSON.stringify({ aud, exp, sub })));
  const t = s + '.' + b64(await C.sign({ name: 'ECDSA', hash: 'SHA-256' }, k.key, enc(s))); k.t.set(aud, { t, exp }); return t;
}
// التنبيه ينقفل بمفتاح الجهاز نفسه (RFC 8291)، فخدمة التنبيه ما تقرا شنو فيه
async function seal(sub, text) {
  const ua = un64(sub.p256dh), me = await C.generateKey(EC('ECDH'), true, ['deriveBits']), pub = await C.exportKey('raw', me.publicKey), salt = crypto.getRandomValues(new Uint8Array(16));
  const hk = async (salt, ikm, info, n) => C.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, await C.importKey('raw', ikm, 'HKDF', false, ['deriveBits']), n * 8);
  const both = await C.deriveBits({ name: 'ECDH', public: await C.importKey('raw', ua, EC('ECDH'), false, []) }, me.privateKey, 256), ikm = await hk(un64(sub.auth), both, cat(enc('WebPush: info\0'), ua, pub), 32);
  const key = await C.importKey('raw', await hk(salt, ikm, enc('Content-Encoding: aes128gcm\0'), 16), 'AES-GCM', false, ['encrypt']), iv = await hk(salt, ikm, enc('Content-Encoding: nonce\0'), 12);
  return cat(salt, new Uint8Array([0, 0, 16, 0, 65]), pub, await C.encrypt({ name: 'AES-GCM', iv }, key, cat(enc(text), new Uint8Array([2]))));
}
async function ring(env, dev, sub, m, again) {
  const k = await vapid(env), t = await pass(k, new URL(sub.endpoint).origin, env.ORIGINS.split(',')[0]), body = await seal(sub, JSON.stringify(m));
  const r = await fetch(sub.endpoint, { method: 'POST', headers: { ttl: '28800', urgency: 'high', 'content-encoding': 'aes128gcm', 'content-type': 'application/octet-stream', authorization: `vapid t=${t}, k=${k.pub}` }, body }).catch(() => new Response(null, { status: 503 }));
  if (!again && (r.status === 429 || r.status >= 500)) { await new Promise(f => setTimeout(f, 1500)); return ring(env, dev, sub, m, 1); }   // علقت لحظة: مرة ثانية
  if (r.status === 404 || r.status === 410) await env.BOOKS.delete(dev); else if (!r.ok) console.warn('push', r.status, new URL(sub.endpoint).host); return r.status;   // ٤٠٤ و٤١٠: العنوان انلغى. الجهاز يعرف من had وياخذ عنوان يديد
}
// c: موعد مقفول بمفتاح الشخص، ومفتاحه ما يوصل هني أبداً. الي بدونه من نسخة قديمة من البرنامج
const S = (x, n) => String(x ?? '').slice(0, n), row = x => x && Number.isFinite(x.due) && (typeof x.c === 'string' ? /^[\w-]{24,2000}$/.test(x.c) && { due: Math.round(x.due), c: x.c } : /^\/[\w/?=&.-]*$/.test(x.url || '/') && { id: S(x.id, 80), due: Math.round(x.due), title: S(x.title, 120), body: S(x.body, 300), url: S(x.url || '/', 200) });
async function bell(q, env, w) {
  if (q.method === 'GET') return J(200, { key: (await vapid(env)).pub, c: 1 }); if (q.method !== 'PUT') return no(405, 'method'); if (!(+q.headers.get('content-length') <= 400000)) return no(413, 'big');
  const b = await q.json().catch(() => 0), mine = `push/${w.id}/`; if (!b || typeof b !== 'object') return no(400, 'json'); const at = async u => mine + 's/' + [...new Uint8Array(await C.digest('SHA-256', enc(u)))].slice(0, 12).map(x => x.toString(16).padStart(2, '0')).join('') + '.json';
  if (b.off) await env.BOOKS.delete(await at(S(b.off, 1000)));
  if (Array.isArray(b.rows)) await env.BOOKS.put(mine + 'plan.json', JSON.stringify(b.rows.slice(0, 700).map(row).filter(Boolean)));
  if (!b.sub) return J(200, { ok: 1 });
  const { endpoint, p256dh, auth } = b.sub, len = s => { try { return un64(String(s)).length; } catch { return 0; } }; if (!good(endpoint) || len(p256dh) !== 65 || len(auth) !== 16) return no(400, 'sub');
  const dev = await at(endpoint), tail = dev.slice(mine.length), sub = { endpoint, p256dh, auth }, devs = []; if (b.had && !await env.BOOKS.head(dev)) return J(200, { ok: 1, lost: 1 }); await env.BOOKS.put(dev, JSON.stringify(sub));
  // نفس الجهاز بحساب ثاني؟ يروح من هناك. وأكثر من ٨ أجهزة؟ يروح أقدمهم
  await each(env, 'push/', o => { if (o.key !== dev && (o.key.endsWith('/' + tail) || o.key.startsWith(mine + 's/'))) devs.push(o); }); const old = devs.filter(o => o.key.startsWith(mine)).sort((x, y) => y.uploaded - x.uploaded).slice(7); for (const o of devs) if (!o.key.startsWith(mine) || old.includes(o)) await env.BOOKS.delete(o.key);
  return J(200, { ok: 1, sent: b.hello ? await ring(env, dev, sub, row({ id: 'hello', due: 0, ...b.hello })) : undefined });
}
// كل دقيقة: الي وصل وقته من آخر مرة اشتغلنا فيها، ولو تأخرت دقيقة أو أكثر ما يطوف شي
const held = new Map(), read = async (env, o) => { const h = held.get(o.key); if (h?.e === o.etag) return h.v; const v = await (await env.BOOKS.get(o.key))?.json(); if (held.size > 300) held.clear(); held.set(o.key, { e: o.etag, v }); return v; };
async function tick(env, to) {
  const P = new Map(); await each(env, 'push/', o => { const [, id, f, d] = o.key.split('/'), u = P.get(id) || { devs: [] }; if (d) u.devs.push(o); else if (f === 'plan.json') u.plan = o; P.set(id, u); }); const U = [...P.values()].filter(u => u.plan && u.devs.length); if (!U.length) return;
  const L = await env.BOOKS.get('sys/last.json'), from = Math.max(L ? await L.json() : to - 60000, to - 1200000); await env.BOOKS.put('sys/last.json', JSON.stringify(to));
  await Promise.allSettled(U.map(async u => { const due = (await read(env, u.plan) || []).filter(x => x.due > from && x.due <= to); if (due.length) await Promise.allSettled(u.devs.map(async o => { const sub = await read(env, o); if (sub) for (const x of due) await ring(env, o.key, sub, x.c ? { c: x.c } : { id: x.id, title: x.title, body: x.body, url: x.url }); })); }));
}

// نسخة احتياطية وحدة بالشهر لكل حساب، وآخر ٤ بس. اليوم لازم يكون اليوم صج، عشان جهاز ساعته غلط ما يطرد النسخ الصح
async function copies(q, env, w, day) {
  const at = `bk/${w.id}/`, L = []; if (day && q.method === 'GET') { const o = await env.BOOKS.get(at + day); return o ? new Response(o.body, { headers: { 'content-type': 'application/octet-stream', 'cache-control': 'private, no-store' } }) : no(404, 'not_found'); }
  if (day ? q.method !== 'PUT' : q.method !== 'GET') return no(405, 'method'); await each(env, at, o => L.push(o.key.slice(at.length))); L.sort(); if (!day) return J(200, { days: L });
  const n = +q.headers.get('content-length'); if (!(n > 0) || !q.body) return no(411, 'length'); if (n > 5e6) return no(413, 'big'); if (!(Math.abs(Date.parse(day) - Date.now()) < 1728e5)) return no(400, 'day');
  if (!L.some(x => x.slice(0, 7) === day.slice(0, 7))) { await env.BOOKS.put(at + day, q.body); L.push(day); L.sort(); for (const x of L.splice(0, Math.max(0, L.length - 4))) await env.BOOKS.delete(at + x); } return J(200, { days: L });
}

async function run(q, env) {
  const { pathname } = new URL(q.url), m = pathname.match(FILE), k = pathname.match(/^\/bk(?:\/(\d{4}-\d\d-\d\d))?$/), C = cfg(env); if (pathname === '/') return new Response(HI, { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' } }); if (pathname === '/box' && q.method === 'GET') return J(200, { key: (await lock(env)).pub }); if (!m && !k && !['/list', '/push', '/box'].includes(pathname)) return no(404, 'path');
  const w = await who(q, env); if (w instanceof Response) return w; if (pathname === '/push') return bell(q, env, w); if (k) return copies(q, env, w, k[1]); if (pathname === '/box') return q.method === 'PUT' ? unlock(q, env) : no(405, 'method'); const mine = w.id + '/', key = m && (m[1] === 's' ? ALL : mine) + m[2], boss = w.role === 'owner';
  if (!m) { if (q.method !== 'GET') return no(405, 'method'); const files = {}, shared = {}; let used = 0; await each(env, mine, o => { files[o.key.slice(mine.length)] = o.size; used += o.size; }); await each(env, ALL, o => { shared[o.key.slice(ALL.length)] = o.size; if (boss) used += o.size; }); return J(200, { files, shared, used, room: C.share[w.role] }); }
  if (q.method === 'GET') { const o = await env.BOOKS.get(key); return o ? new Response(o.body, { headers: { 'content-type': 'application/pdf', 'cache-control': 'private, no-store' } }) : no(404, 'not_found'); }
  if (m[1] === 's' && !boss) return no(403, 'owner'); if (q.method === 'DELETE') { await env.BOOKS.delete(key); return J(204); }
  if (q.method !== 'PUT') return no(405, 'method');
  const n = +q.headers.get('content-length'); if (!(n > 0) || !q.body) return no(411, 'length'); if (n > C.max) return no(413, 'big'); if (q.headers.get('content-type') !== 'application/pdf') return no(415, 'type');
  let own = n, all = n; await each(env, '', o => { if (o.key === key) return; all += o.size; if (o.key.startsWith(mine) || boss && o.key.startsWith(ALL)) own += o.size; }); if (own > C.share[w.role] || all > C.cap) return no(507, 'full');
  const o = await env.BOOKS.put(key, q.body, { httpMetadata: { contentType: 'application/pdf' } }); return J(200, { size: o.size });
}
export default {
  async fetch(q, env) {
    const from = q.headers.get('origin'), ok = env.ORIGINS.split(',').includes(from), H = ok ? { 'access-control-allow-origin': from, vary: 'origin' } : {};
    if (q.method === 'OPTIONS') return J(204, 0, { ...H, 'access-control-allow-methods': 'GET, PUT, DELETE', 'access-control-allow-headers': 'authorization, content-type', 'access-control-max-age': '86400' });
    let r; try { r = await run(q, env); } catch (e) { console.error(e); r = no(500, 'error'); }
    for (const [k, v] of Object.entries(H)) r.headers.set(k, v); return r;
  },
  scheduled(ev, env) { return tick(env, ev.scheduledTime); },
};
