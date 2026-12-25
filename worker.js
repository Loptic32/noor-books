// مخزن كتب نور على Cloudflare R2. كل حساب يوصل لكتبه بس، والحساب نفسه يتأكد منه Supabase.
// المجاني ١٠ جيجا، فنوقف الرفع قبلها (CAP) عشان ما تنحسب فلوس أبداً.
//   GET /list          كتبي وأحجامها     PUT /f/<ملف>  رفع     GET /f/<ملف>  تنزيل     DELETE /f/<ملف>  حذف
//   /s/<ملف> نفسها حق الكتب المشتركة: الكل يقراها، وصاحب البرنامج بس يرفعها ويحذفها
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

async function run(q, env) {
  const { pathname } = new URL(q.url), m = pathname.match(FILE), C = cfg(env); if (pathname === '/') return new Response(HI, { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' } }); if (!m && pathname !== '/list') return no(404, 'path');
  const w = await who(q, env); if (w instanceof Response) return w; const mine = w.id + '/', key = m && (m[1] === 's' ? ALL : mine) + m[2], boss = w.role === 'owner';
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
};
