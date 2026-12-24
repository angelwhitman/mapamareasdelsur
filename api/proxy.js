import crypto from 'node:crypto';
import { TABLA_PRECIOS_F2 } from '../lib/precios-fase2.js';

const BOT_UA_RE = /(curl|wget|python|requests|httpx|aiohttp|scrapy|httpclient|axios|node-fetch|undici|go-http-client|java\/|okhttp|libwww|headlesschrome|playwright|puppeteer|phantomjs|selenium|webdriver|gptbot|oai-searchbot|chatgpt-user|claudebot|anthropic|perplexity|bytespider|ccbot|ahrefs|semrush|mj12bot|dotbot|petalbot|postman|insomnia|httpie)/i;
const SESSION_TTL_MS = 2 * 60 * 60 * 1000; // 2 horas
const MIN_QUOTE_AGE_MS = 2000; // 2s desde que el mapa terminó de cargar (imperceptible para humanos, bloquea ráfagas de scripts)
const MAX_BODY_BYTES = 6 * 1024 * 1024; // 6 MB (suficiente para baucher comprimido en reservas)

function getClientIp(request) {
  const vercelIp = request.headers.get('x-vercel-forwarded-for');
  if (vercelIp) return vercelIp.split(',')[0].trim();
  const xff = request.headers.get('x-forwarded-for');
  if (xff) return xff.split(',')[0].trim();
  const realIp = request.headers.get('x-real-ip');
  return realIp ? realIp.trim() : 'unknown';
}

function hmacHex(value, secret, len = 16) {
  return crypto.createHmac('sha256', secret).update(String(value || '')).digest('hex').slice(0, len);
}

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a || ''));
  const bufB = Buffer.from(String(b || ''));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function createSessionToken(ipHash, uaHash, secret) {
  const ts = Date.now().toString(36);
  const payload = `${ts}.${ipHash}.${uaHash}`;
  const sig = hmacHex(payload, secret, 24);
  return `${payload}.${sig}`;
}

function verifySessionToken(token, ipHash, uaHash, secret) {
  if (!token || typeof token !== 'string') return { ok: false, reason: 'missing' };
  const parts = token.trim().split('.');
  if (parts.length !== 4) return { ok: false, reason: 'format' };
  const [tsStr, tIp, tUa, sig] = parts;
  const expected = hmacHex(`${tsStr}.${tIp}.${tUa}`, secret, 24);
  if (!safeEqual(sig, expected)) return { ok: false, reason: 'sig' };
  if (!safeEqual(tIp, ipHash) || !safeEqual(tUa, uaHash)) return { ok: false, reason: 'binding' };
  const ts = parseInt(tsStr, 36);
  if (!Number.isFinite(ts)) return { ok: false, reason: 'ts' };
  const age = Date.now() - ts;
  if (age < 0 || age > SESSION_TTL_MS) return { ok: false, reason: 'expired' };
  return { ok: true, age };
}

function readCookie(request, name) {
  const raw = request.headers.get('cookie') || '';
  const match = raw.match(new RegExp(`(?:^|;\\s*)${name}=([^;]+)`));
  return match ? decodeURIComponent(match[1]) : '';
}

function isSameOriginAllowed(request) {
  const host = (request.headers.get('x-forwarded-host') || request.headers.get('host') || '').toLowerCase();
  if (!host) return false;
  const origin = (request.headers.get('origin') || '').toLowerCase();
  const referer = (request.headers.get('referer') || '').toLowerCase();
  const secFetchSite = (request.headers.get('sec-fetch-site') || '').toLowerCase();

  if (secFetchSite && secFetchSite !== 'same-origin' && secFetchSite !== 'none') {
    return false;
  }

  const httpsPrefix = `https://${host}`;
  const httpPrefix = host.startsWith('localhost') || host.startsWith('127.0.0.1') ? `http://${host}` : '';

  if (origin) {
    return origin === httpsPrefix || (httpPrefix && origin === httpPrefix);
  }
  if (referer) {
    return referer.startsWith(httpsPrefix + '/') || referer === httpsPrefix || (httpPrefix && referer.startsWith(httpPrefix));
  }
  return false;
}

function isSuspiciousUserAgent(ua) {
  if (!ua || ua.length < 18) return true;
  if (BOT_UA_RE.test(ua)) return true;
  // Navegadores reales incluyen Mozilla/5.0 o similar
  if (!/mozilla\/5\.0/i.test(ua)) return true;
  return false;
}

function jsonResponse(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'private, no-store, max-age=0',
      'X-Robots-Tag': 'noindex, nofollow',
      ...extraHeaders,
    },
  });
}

export async function GET(request) {
  const appsScriptUrl = process.env.APPS_SCRIPT_URL;
  const proxySecret = process.env.PROXY_SECRET;
  if (!appsScriptUrl || !proxySecret) {
    console.error('[proxy GET] Missing APPS_SCRIPT_URL or PROXY_SECRET');
    return jsonResponse({ error: 'server_misconfigured' }, 500);
  }

  const ua = request.headers.get('user-agent') || '';
  if (isSuspiciousUserAgent(ua)) {
    return jsonResponse({ error: 'forbidden_client' }, 403);
  }

  const ip = getClientIp(request);
  const ipHash = hmacHex(`ip:${ip}`, proxySecret, 16);
  const uaHash = hmacHex(`ua:${ua}`, proxySecret, 12);

  try {
    const upstream = await fetch(appsScriptUrl, {
      method: 'GET',
      redirect: 'follow',
      headers: { Accept: 'application/json' },
    });

    if (!upstream.ok) {
      console.error('[proxy GET] Upstream HTTP', upstream.status);
      return jsonResponse({ error: 'upstream_error' }, 502);
    }

    const data = await upstream.json();
    const token = createSessionToken(ipHash, uaHash, proxySecret);
    data._st = token;

    return jsonResponse(data, 200, {
      'Set-Cookie': `mds_s=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Lax; Path=/api; Max-Age=7200`,
    });
  } catch (err) {
    console.error('[proxy GET] Fetch error:', err?.message || err);
    return jsonResponse({ error: 'upstream_unreachable' }, 502);
  }
}

export async function POST(request) {
  const appsScriptUrl = process.env.APPS_SCRIPT_URL;
  const proxySecret = process.env.PROXY_SECRET;
  if (!appsScriptUrl || !proxySecret) {
    console.error('[proxy POST] Missing APPS_SCRIPT_URL or PROXY_SECRET');
    return jsonResponse({ status: 'error', error: 'server_misconfigured' }, 500);
  }

  const ua = request.headers.get('user-agent') || '';
  if (isSuspiciousUserAgent(ua) || !isSameOriginAllowed(request)) {
    return jsonResponse({ status: 'forbidden', error: 'blocked_request' }, 403);
  }

  const contentLength = parseInt(request.headers.get('content-length') || '0', 10);
  if (contentLength > MAX_BODY_BYTES) {
    return jsonResponse({ status: 'error', error: 'payload_too_large' }, 413);
  }

  const ip = getClientIp(request);
  const ipHash = hmacHex(`ip:${ip}`, proxySecret, 16);
  const uaHash = hmacHex(`ua:${ua}`, proxySecret, 12);

  // Verificar token firmado en Cookie HttpOnly o en header X-MDS-Token (compatibilidad con in-app browsers)
  const cookieToken = readCookie(request, 'mds_s');
  const headerToken = request.headers.get('x-mds-token') || '';
  let verif = verifySessionToken(cookieToken, ipHash, uaHash, proxySecret);
  if (!verif.ok && headerToken) {
    verif = verifySessionToken(headerToken, ipHash, uaHash, proxySecret);
  }

  if (!verif.ok) {
    const status = verif.reason === 'expired' ? 401 : 403;
    return jsonResponse({ status: 'error', error: verif.reason === 'expired' ? 'session_expired' : 'invalid_session' }, status);
  }

  let bodyObj;
  try {
    const raw = await request.text();
    if (raw.length > MAX_BODY_BYTES) {
      return jsonResponse({ status: 'error', error: 'payload_too_large' }, 413);
    }
    bodyObj = JSON.parse(raw);
    if (!bodyObj || typeof bodyObj !== 'object' || Array.isArray(bodyObj)) {
      return jsonResponse({ status: 'error', error: 'bad_request' }, 400);
    }
  } catch {
    return jsonResponse({ status: 'error', error: 'invalid_json' }, 400);
  }

  const esCotizacionPublica =
    bodyObj.solicitarPrecios === true ||
    bodyObj.action === 'cotizar_lote' ||
    bodyObj.action === 'enviar_cotizacion_pdf';

  if (esCotizacionPublica && verif.age < MIN_QUOTE_AGE_MS) {
    return jsonResponse({ status: 'forbidden', error: 'too_fast' }, 403);
  }

  // Eliminar cualquier intento del cliente de suplantar campos internos e inyectar datos confiables del Edge
  delete bodyObj._proxySecret;
  delete bodyObj._ipHash;
  delete bodyObj._geoCountry;

  bodyObj._proxySecret = proxySecret;
  bodyObj._ipHash = ipHash;
  bodyObj._geoCountry = (request.headers.get('x-vercel-ip-country') || '').slice(0, 8);

  try {
    const upstream = await fetch(appsScriptUrl, {
      method: 'POST',
      redirect: 'follow',
      headers: { 'Content-Type': 'text/plain;charset=utf-8' },
      body: JSON.stringify(bodyObj),
    });

    const text = await upstream.text();
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      console.error('[proxy POST] Non-JSON upstream response:', text.slice(0, 200));
      return jsonResponse({ status: 'error', error: 'upstream_invalid_response' }, 502);
    }

    if (parsed && typeof parsed === 'object') {
      const reqLote = parseInt(bodyObj.lote || bodyObj.loteId || '', 10);
      if (parsed.preciosLote && Number.isFinite(reqLote) && TABLA_PRECIOS_F2[reqLote]) {
        parsed.preciosLote = TABLA_PRECIOS_F2[reqLote];
      }
      if (parsed.precios && typeof parsed.precios === 'object') {
        parsed.precios = TABLA_PRECIOS_F2;
      }
    }

    return jsonResponse(parsed, 200);
  } catch (err) {
    console.error('[proxy POST] Upstream fetch error:', err?.message || err);
    return jsonResponse({ status: 'error', error: 'upstream_unreachable' }, 502);
  }
}
