import crypto from 'node:crypto';

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a || ''));
  const bufB = Buffer.from(String(b || ''));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

const SUPERVISOR_KEYBOARD = {
  keyboard: [
    [{ text: '📊 Resumen IA' }, { text: '📋 Reservas' }, { text: '⏰ Pendientes' }],
    [{ text: '🔥 Leads' }, { text: '🗺️ Inventario' }, { text: '💬 Plantillas' }],
  ],
  resize_keyboard: true,
  is_persistent: true,
};

async function sendTelegram(botToken, chatId, text) {
  const url = `https://api.telegram.org/bot${botToken}/sendMessage`;
  let remaining = String(text || '').trim() || 'Sin respuesta.';
  let idx = 0;
  while (remaining.length > 0) {
    const chunk = remaining.slice(0, 3900);
    remaining = remaining.slice(3900);
    const isLast = remaining.length === 0;
    const payload = {
      chat_id: chatId,
      text: chunk,
      disable_web_page_preview: true,
    };
    if (isLast || idx === 0) payload.reply_markup = SUPERVISOR_KEYBOARD;
    await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    idx++;
  }
}

async function sendTyping(botToken, chatId) {
  try {
    await fetch(`https://api.telegram.org/bot${botToken}/sendChatAction`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: chatId, action: 'typing' }),
    });
  } catch {
    // non-fatal
  }
}

export async function GET() {
  return new Response(JSON.stringify({ ok: true, service: 'mareas-supervisor-telegram' }), {
    status: 200,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'X-Robots-Tag': 'noindex' },
  });
}

export async function POST(request) {
  const botToken = process.env.TELEGRAM_BOT_TOKEN;
  const adminChatId = process.env.TELEGRAM_ADMIN_CHAT_ID;
  const webhookSecret = process.env.TELEGRAM_WEBHOOK_SECRET;
  const appsScriptUrl = process.env.APPS_SCRIPT_URL;
  const proxySecret = process.env.PROXY_SECRET;

  if (!botToken || !adminChatId || !webhookSecret || !appsScriptUrl || !proxySecret) {
    console.error('[telegram] Missing required environment variables');
    return new Response('Misconfigured', { status: 500 });
  }

  const incomingSecret = request.headers.get('x-telegram-bot-api-secret-token') || '';
  if (!safeEqual(incomingSecret, webhookSecret)) {
    return new Response('Forbidden', { status: 403 });
  }

  let update;
  try {
    update = await request.json();
  } catch {
    return new Response('Bad Request', { status: 400 });
  }

  const msg = update && update.message;
  const chatId = msg && msg.chat && msg.chat.id;
  const text = msg && typeof msg.text === 'string' ? msg.text.trim() : '';

  // Candado estricto: ignorar silenciosamente a cualquier persona distinta al Admin
  if (!chatId || String(chatId) !== String(adminChatId)) {
    return new Response('OK', { status: 200 });
  }

  if (!text) {
    await sendTelegram(botToken, chatId, 'Escribime en texto tu consulta o usá /resumen, /reservas, /leads, /inventario o /pendientes.');
    return new Response('OK', { status: 200 });
  }

  await sendTyping(botToken, chatId);

  try {
    const upstream = await fetch(appsScriptUrl, {
      method: 'POST',
      redirect: 'follow',
      headers: { 'Content-Type': 'text/plain;charset=utf-8' },
      body: JSON.stringify({
        action: 'supervisor_ia',
        mensaje: text.slice(0, 1000),
        _proxySecret: proxySecret,
      }),
    });

    const raw = await upstream.text();
    let data = null;
    try {
      data = JSON.parse(raw);
    } catch {
      console.error('[telegram] Upstream non-JSON:', raw.slice(0, 200));
    }

    if (data && data.status === 'success' && data.reply) {
      await sendTelegram(botToken, chatId, data.reply);
    } else if (data && data.error === 'datos_invalidos') {
      await sendTelegram(
        botToken,
        chatId,
        '⚙️ ¡Ya estoy conectado en Vercel! Solo falta pegar la última versión de codigo.gs en Google Apps Script y publicar Nueva Versión para activar el Supervisor IA.'
      );
    } else {
      console.error('[telegram] Unexpected upstream payload:', raw.slice(0, 250));
      await sendTelegram(
        botToken,
        chatId,
        '⚠️ Tuve un retraso conectando con tu hoja de Google Sheets. Intentá de nuevo en unos segundos.'
      );
    }
  } catch (err) {
    console.error('[telegram] Upstream error:', err?.message || err);
    await sendTelegram(botToken, chatId, '⚠️ Error temporal de conexión con el servidor. Probá nuevamente.');
  }

  return new Response('OK', { status: 200 });
}
