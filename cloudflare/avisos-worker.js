// Bai Bai Gestión · servicio de avisos (Cloudflare Worker, plan gratis)
// Recibe un aviso desde la app y lo manda como notificación push a los celulares.
// Secreto necesario en Cloudflare (Settings › Variables and Secrets):
//   VAPID_PRIVATE = la clave privada (texto JSON que empieza con {"kty":"EC"...)
// Solo acepta pedidos de usuarios con sesión iniciada en Bai Bai Gestión (Firebase baibai-gestion).

const PROJECT = 'baibai-gestion';
const ORIGENES = ['https://baibai.alumapp.com.ar'];
const VAPID_PUBLIC = 'BE0eGImPKkJJeuLUdmVCH-O9VI9g5Sau2lElMRtlb1IyLpKvDi0xWjTRrq8WMxntEu-7NRRp2D8LNzfm9cwxyyA';
const CONTACTO = 'mailto:avisos@alumapp.com.ar';

const enc = new TextEncoder();
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return Uint8Array.from(atob(s), (c) => c.charCodeAt(0)); };
const concat = (...a) => { const n = a.reduce((x, y) => x + y.length, 0), o = new Uint8Array(n); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };

async function hmac(key, data) {
  const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, data));
}

/* ---------- verificar que quien manda está logueado en la app ---------- */
let jwks = null, jwksT = 0;
async function claves() {
  if (jwks && Date.now() - jwksT < 3600e3) return jwks;
  const r = await fetch('https://www.googleapis.com/robot/v1/metadata/jwk/securetoken@system.gserviceaccount.com');
  jwks = (await r.json()).keys; jwksT = Date.now(); return jwks;
}
async function verificarToken(tok) {
  const [h, p, s] = String(tok || '').split('.');
  if (!s) return null;
  const head = JSON.parse(new TextDecoder().decode(unb64u(h)));
  const body = JSON.parse(new TextDecoder().decode(unb64u(p)));
  const now = Date.now() / 1000;
  if (head.alg !== 'RS256' || body.aud !== PROJECT || body.iss !== 'https://securetoken.google.com/' + PROJECT || body.exp < now || !body.sub) return null;
  const jwk = (await claves()).find((k) => k.kid === head.kid);
  if (!jwk) return null;
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, unb64u(s), enc.encode(h + '.' + p));
  return ok ? body.sub : null;
}

/* ---------- web push (RFC 8291 + VAPID) ---------- */
async function vapidJWT(endpoint, env) {
  const aud = new URL(endpoint).origin;
  const head = b64u(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const body = b64u(enc.encode(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: CONTACTO })));
  const key = await crypto.subtle.importKey('jwk', JSON.parse(env.VAPID_PRIVATE), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(head + '.' + body));
  return head + '.' + body + '.' + b64u(sig);
}
async function cifrar(sub, texto) {
  const uaPub = unb64u(sub.keys.p256dh), auth = unb64u(sub.keys.auth);
  const eph = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const asPub = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
  const uaKey = await crypto.subtle.importKey('raw', uaPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const secreto = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, eph.privateKey, 256));
  const prkKey = await hmac(auth, secreto);
  const ikm = (await hmac(prkKey, concat(enc.encode('WebPush: info\0'), uaPub, asPub, new Uint8Array([1])))).slice(0, 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const prk = await hmac(salt, ikm);
  const cek = (await hmac(prk, concat(enc.encode('Content-Encoding: aes128gcm\0'), new Uint8Array([1])))).slice(0, 16);
  const nonce = (await hmac(prk, concat(enc.encode('Content-Encoding: nonce\0'), new Uint8Array([1])))).slice(0, 12);
  const k = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, k, concat(enc.encode(texto), new Uint8Array([2]))));
  const rs = new Uint8Array([0, 0, 16, 0]);
  return concat(salt, rs, new Uint8Array([asPub.length]), asPub, ct);
}
async function mandar(sub, payload, env) {
  const body = await cifrar(sub, JSON.stringify(payload));
  const jwt = await vapidJWT(sub.endpoint, env);
  const r = await fetch(sub.endpoint, {
    method: 'POST', body,
    headers: { 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', TTL: '86400', Urgency: 'high', Authorization: `vapid t=${jwt}, k=${VAPID_PUBLIC}` },
  });
  return r.status;
}

/* ---------- entrada ---------- */
export default {
  async fetch(req, env) {
    const origin = req.headers.get('Origin') || '';
    const cors = { 'Access-Control-Allow-Origin': ORIGENES.includes(origin) ? origin : ORIGENES[0], 'Access-Control-Allow-Methods': 'POST, OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type, Authorization', Vary: 'Origin' };
    const res = (o, st = 200) => new Response(JSON.stringify(o), { status: st, headers: { ...cors, 'Content-Type': 'application/json' } });
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    if (req.method === 'GET') return res({ ok: true, servicio: 'Avisos Bai Bai Gestión', clave: !!env.VAPID_PRIVATE });
    if (req.method !== 'POST') return res({ error: 'método' }, 405);
    if (!ORIGENES.includes(origin)) return res({ error: 'origen' }, 403);
    if (!env.VAPID_PRIVATE) return res({ error: 'falta VAPID_PRIVATE' }, 500);
    const uid = await verificarToken((req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '')).catch(() => null);
    if (!uid) return res({ error: 'sesión' }, 401);
    let d; try { d = await req.json(); } catch (e) { return res({ error: 'json' }, 400); }
    const subs = (Array.isArray(d.subs) ? d.subs : []).filter((s) => s && typeof s.endpoint === 'string' && /^https:\/\//.test(s.endpoint) && s.keys?.p256dh && s.keys?.auth).slice(0, 60);
    const payload = { title: String(d.title || 'Bai Bai').slice(0, 80), body: String(d.body || '').slice(0, 240), url: String(d.url || './').slice(0, 200), tag: String(d.tag || '').slice(0, 60) };
    const out = await Promise.all(subs.map((s) => mandar(s, payload, env).catch(() => 0)));
    return res({ ok: true, enviados: out.filter((x) => x >= 200 && x < 300).length, vencidos: subs.filter((s, i) => out[i] === 404 || out[i] === 410).map((s) => s.endpoint) });
  },
};
