/**
 * ArtLauncher activation server (Cloudflare Worker, no dependencies).
 *
 *   POST /activate  { code, deviceId, version }  -> { token, kind, serial, expiresAt }
 *   POST /deactivate{ code, deviceId }           -> { ok: true }
 *   GET  /health                                 -> { ok: true, time }
 *
 * Storage: one KV key per license serial (`lic:<serial>`) holding the bound
 * devices, and `blocked:<serial>` for revoked licenses. Codes themselves are
 * HMAC-signed, so the worker never needs a database of issued codes.
 *
 * Deploy:  wrangler deploy --config server/wrangler.toml
 * Secrets: ARTLAUNCHER_LICENSE_SECRET, ARTLAUNCHER_MAX_DEVICES (default 2)
 */
const BASE32 = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const KIND_BYTE = { P: 'pro', L: 'lifetime', B: 'beta' };
const MAX_DEVICES_DEFAULT = 2;
const MAX_CLOUD_BYTES = 256 * 1024;
const TOKEN_TTL_SECONDS = 60 * 60 * 24 * 30;

function normalise(input) {
  return String(input || '')
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '')
    .replace(/^ART/, '');
}

function base32(bytes) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32[(value << (5 - bits)) & 31];
  return out;
}

async function hmac(secret, message) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(message));
  return base32(new Uint8Array(sig));
}

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Headers': 'Content-Type',
      'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
    },
  });
}

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') return json({ ok: true });
    const url = new URL(request.url);

    if (url.pathname === '/health') {
      return json({ ok: true, time: Date.now() });
    }

    const secret = env.ARTLAUNCHER_LICENSE_SECRET;
    if (!secret) return json({ error: 'server not configured' }, 500);
    const maxDevices = Number(env.ARTLAUNCHER_MAX_DEVICES || MAX_DEVICES_DEFAULT);

    let body;
    try {
      body = await request.json();
    } catch {
      return json({ error: 'bad request' }, 400);
    }

    const normalised = normalise(body.code);
    if (normalised.length !== 19) return json({ error: 'Неверный формат кода' }, 400);
    const typeChar = normalised[0];
    const kind = KIND_BYTE[typeChar];
    if (!kind) return json({ error: 'Неизвестный тип лицензии' }, 400);
    const serial = normalised.slice(1, 9);
    const mac = normalised.slice(9);
    const expected = (await hmac(secret, `artlauncher:${typeChar}${serial}`)).slice(0, 10);
    if (mac !== expected) return json({ error: 'Код не найден или истёк' }, 404);

    if (url.pathname === '/activate') {
      const deviceId = String(body.deviceId || '').slice(0, 64);
      if (!deviceId) return json({ error: 'Не указано устройство' }, 400);

      if (env.LICENSES) {
        const blocked = await env.LICENSES.get(`blocked:${serial}`);
        if (blocked) return json({ error: 'Лицензия отозвана' }, 403);

        const key = `lic:${serial}`;
        const devices = JSON.parse((await env.LICENSES.get(key)) || '[]');
        if (!devices.includes(deviceId)) {
          if (devices.length >= maxDevices) {
            return json({ error: `Достигнут лимит устройств (${maxDevices}). Отвяжите лицензию на другом ПК.` }, 409);
          }
          devices.push(deviceId);
          await env.LICENSES.put(key, JSON.stringify(devices));
        }
      }

      const expiresAt = Date.now() + TOKEN_TTL_SECONDS * 1000;
      const token = await hmac(secret, `token:${serial}:${deviceId}:${expiresAt}`);
      return json({ ok: true, kind, serial, token, expiresAt });
    }

    if (url.pathname === '/deactivate') {
      const deviceId = String(body.deviceId || '').slice(0, 64);
      if (env.LICENSES) {
        const key = `lic:${serial}`;
        const devices = JSON.parse((await env.LICENSES.get(key)) || '[]');
        const next = devices.filter((d) => d !== deviceId);
        await env.LICENSES.put(key, JSON.stringify(next));
      }
      return json({ ok: true });
    }

    // ---- cloud sync of packs/settings -------------------------------------
    // A synced blob is keyed by the licence serial, so a code carries the data
    // between machines. The payload is opaque JSON written by the launcher.
    if (url.pathname === '/cloud/push' || url.pathname === '/cloud/pull') {
      if (!env.LICENSES) return json({ error: 'cloud storage is not configured' }, 501);

      if (url.pathname === '/cloud/pull') {
        const stored = await env.LICENSES.get(`cloud:${serial}`);
        return json({ ok: true, payload: stored ? JSON.parse(stored) : null });
      }

      const payload = body.payload;
      if (!payload || typeof payload !== 'object') return json({ error: 'нет данных' }, 400);
      const encoded = JSON.stringify(payload);
      if (encoded.length > MAX_CLOUD_BYTES) {
        return json({ error: `Слишком большой объём данных (${Math.round(encoded.length / 1024)} КБ)` }, 413);
      }
      await env.LICENSES.put(`cloud:${serial}`, encoded);
      return json({ ok: true, size: encoded.length, savedAt: Date.now() });
    }

    // ---- friends ----------------------------------------------------------
    // A friend is another licence serial. Each account keeps its friend list and
    // its own presence blob (`presence:<serial>`), refreshed by the launcher.
    if (url.pathname.startsWith('/friends')) {
      if (!env.LICENSES) return json({ error: 'friends storage is not configured' }, 501);
      const me = serial;
      const load = async (key, fallback) => JSON.parse((await env.LICENSES.get(key)) || JSON.stringify(fallback));
      const friendsKey = `friends:${me}`;
      const requestsKey = `requests:${me}`;

      if (url.pathname === '/friends/list') {
        const friends = await load(friendsKey, []);
        const presence = {};
        for (const friend of friends) {
          presence[friend] = JSON.parse((await env.LICENSES.get(`presence:${friend}`)) || 'null');
        }
        return json({ ok: true, friends, presence, requests: await load(requestsKey, []) });
      }

      if (url.pathname === '/friends/add') {
        const target = normalise(body.friendCode);
        if (target.length !== 19) return json({ error: 'Неверный формат кода друга' }, 400);
        const targetType = target[0];
        if (!KIND_BYTE[targetType]) return json({ error: 'Неизвестный тип лицензии' }, 400);
        const targetSerial = target.slice(1, 9);
        const targetMac = target.slice(9);
        const expectedTarget = (await hmac(secret, `artlauncher:${targetType}${targetSerial}`)).slice(0, 10);
        if (targetMac !== expectedTarget) return json({ error: 'Код друга не существует' }, 404);
        if (targetSerial === me) return json({ error: 'Это ваш собственный код' }, 400);

        const friends = await load(friendsKey, []);
        if (friends.includes(targetSerial)) return json({ ok: true, already: true });

        const theirRequests = await load(`requests:${targetSerial}`, []);
        if (!theirRequests.includes(me)) {
          theirRequests.push(me);
          await env.LICENSES.put(`requests:${targetSerial}`, JSON.stringify(theirRequests));
        }
        return json({ ok: true, pending: true });
      }

      if (url.pathname === '/friends/accept') {
        const from = String(body.from || '').slice(0, 16);
        const requests = await load(requestsKey, []);
        if (!requests.includes(from)) return json({ error: 'Заявка не найдена' }, 404);
        await env.LICENSES.put(requestsKey, JSON.stringify(requests.filter((r) => r !== from)));

        const mine = await load(friendsKey, []);
        if (!mine.includes(from)) mine.push(from);
        await env.LICENSES.put(friendsKey, JSON.stringify(mine));

        const theirs = await load(`friends:${from}`, []);
        if (!theirs.includes(me)) theirs.push(me);
        await env.LICENSES.put(`friends:${from}`, JSON.stringify(theirs));
        return json({ ok: true });
      }

      if (url.pathname === '/friends/remove') {
        const target = String(body.friend || '').slice(0, 16);
        const mine = (await load(friendsKey, [])).filter((f) => f !== target);
        await env.LICENSES.put(friendsKey, JSON.stringify(mine));
        const theirs = (await load(`friends:${target}`, [])).filter((f) => f !== me);
        await env.LICENSES.put(`friends:${target}`, JSON.stringify(theirs));
        await env.LICENSES.put(`presence:${me}`, 'null');
        return json({ ok: true });
      }

      // Heartbeat: the launcher publishes what it is doing right now.
      if (url.pathname === '/friends/presence') {
        const payload = {
          name: String(body.name || '').slice(0, 32),
          instance: String(body.instance || '').slice(0, 64),
          mcVersion: String(body.mcVersion || '').slice(0, 16),
          loader: String(body.loader || '').slice(0, 16),
          playing: Boolean(body.playing),
          updatedAt: Date.now(),
        };
        await env.LICENSES.put(`presence:${me}`, JSON.stringify(payload));
        return json({ ok: true });
      }
    }

    return json({ error: 'not found' }, 404);
  },
};
