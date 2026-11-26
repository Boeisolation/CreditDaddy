// Daily ModelScope "login" through the owner's browser session cookies, fetched fresh from CookieCloud on every run.
//
// Why: the daily magicube grant (200 + 50) is triggered by ONE authenticated GET of /api/v1/users/login/info (measured 2026-10-11:
// balance 350 -> 600 right after that single request); a token-only call never triggers it.  The session cookie is HttpOnly, so it is
// pulled from CookieCloud (the owner's Edge extension -> MoviePilot's local CookieCloud server) instead of being stored here.
//
// Nothing in this file prints a cookie value, the CookieCloud uuid/password or the Telegram token.
import crypto from 'node:crypto';
import fs from 'node:fs';

export const LOGIN_URL = 'https://www.modelscope.cn/api/v1/users/login/info';
const UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36';

// ---- CookieCloud (legacy format: CryptoJS passphrase mode = OpenSSL "Salted__" + EVP_BytesToKey(MD5), AES-256-CBC) ----------------
export function evpKdf(pass, salt, keyLen, ivLen) {
  let d = Buffer.alloc(0), prev = Buffer.alloc(0);
  while (d.length < keyLen + ivLen) {
    prev = crypto.createHash('md5').update(Buffer.concat([prev, Buffer.from(pass), salt])).digest();
    d = Buffer.concat([d, prev]);
  }
  return [d.subarray(0, keyLen), d.subarray(keyLen, keyLen + ivLen)];
}

export function decryptCookieCloud(b64, uuid, password) {
  const pass = crypto.createHash('md5').update(`${uuid}-${password}`).digest('hex').substring(0, 16);
  const raw = Buffer.from(String(b64), 'base64');
  if (raw.subarray(0, 8).toString() !== 'Salted__') throw new Error('not OpenSSL salted format');
  const [key, iv] = evpKdf(pass, raw.subarray(8, 16), 32, 16);
  const dec = crypto.createDecipheriv('aes-256-cbc', key, iv);
  return JSON.parse(Buffer.concat([dec.update(raw.subarray(16)), dec.final()]).toString('utf8'));
}

// cookies of every domain entry whose domain is modelscope.cn or a subdomain, still valid, usable for path "/"
export function pickCookies(cookieData, nowSec = Date.now() / 1000) {
  const byName = new Map();
  for (const list of Object.values(cookieData || {})) {
    for (const c of list || []) {
      const dom = String(c.domain || '').replace(/^\./, '').toLowerCase();
      if (dom !== 'modelscope.cn' && !dom.endsWith('.modelscope.cn')) continue;
      if (c.expirationDate && c.expirationDate < nowSec) continue;
      if (c.path && c.path !== '/' ) continue;
      if (!c.name || c.value === undefined) continue;
      const prev = byName.get(c.name);
      if (!prev || dom.length > prev.domLen) byName.set(c.name, { name: c.name, value: String(c.value), domLen: dom.length });
    }
  }
  return [...byName.values()];
}

export const cookieHeader = (cookies) => cookies.map((c) => `${c.name}=${c.value}`).join('; ');

// ---- login/info classification ------------------------------------------------------------------------------------------------
// ok = authenticated session; expired = the server says we are anonymous; transient = anything else (5xx, odd body)
export function classifyLogin(status, body) {
  if (status === 401 || status === 403) return { ok: false, kind: 'expired', detail: `HTTP ${status}` };
  let j;
  try { j = JSON.parse(body); } catch { return { ok: false, kind: 'transient', detail: `HTTP ${status} non-JSON` }; }
  if (status !== 200) return { ok: false, kind: status >= 500 ? 'transient' : 'expired', detail: `HTTP ${status} Code ${j && j.Code}` };
  const d = j && j.Data;
  if (j && j.Success === true && d && (d.Name || d.NickName || d.HavanaId)) return { ok: true, kind: 'ok', detail: 'authenticated' };
  return { ok: false, kind: 'expired', detail: `HTTP 200 but anonymous (Success=${j && j.Success})` };
}

export async function loginOnce(cfg, fetchImpl = fetch, nowSec = Date.now() / 1000) {
  let enc;
  try {
    const r = await fetchImpl(`${cfg.host.replace(/\/$/, '')}/get/${cfg.uuid}`, { signal: AbortSignal.timeout(20000) });
    if (r.status !== 200) return { ok: false, kind: 'cookiecloud_down', detail: `CookieCloud HTTP ${r.status}` };
    enc = (JSON.parse(await r.text())).encrypted;
  } catch (e) { return { ok: false, kind: 'cookiecloud_down', detail: `CookieCloud unreachable (${e.cause?.code || e.name})` }; }
  let data;
  try { data = decryptCookieCloud(enc, cfg.uuid, cfg.password); } catch { return { ok: false, kind: 'decrypt', detail: 'cannot decrypt CookieCloud data (uuid/password changed?)' }; }
  const cookies = pickCookies(data.cookie_data, nowSec);
  if (!cookies.length) return { ok: false, kind: 'no_cookies', detail: 'no modelscope.cn cookie in CookieCloud (domain not synced, or not logged in in that browser)' };
  let res;
  try {
    res = await fetchImpl(LOGIN_URL, { headers: { Cookie: cookieHeader(cookies), 'User-Agent': UA, Accept: 'application/json' }, signal: AbortSignal.timeout(20000) });
    const out = classifyLogin(res.status, await res.text());
    return { ...out, cookies: cookies.length, syncedAt: data.update_time };
  } catch (e) { return { ok: false, kind: 'transient', detail: `modelscope request failed (${e.cause?.code || e.name})` }; }
}

// ---- alerts via the agy Telegram bot (same credentials file as pt_tasks/gw_tg.py) ------------------------------------------
export function loadEnvFile(path) {
  const env = {};
  for (const line of fs.readFileSync(path, 'utf8').split('\n')) {
    if (!line.includes('=') || line.trimStart().startsWith('#')) continue;
    const i = line.indexOf('=');
    env[line.slice(0, i).trim()] = line.slice(i + 1).trim().replace(/^["']|["']$/g, '');
  }
  return env;
}

export async function sendTelegram(env, text, fetchImpl = fetch) {
  const token = env.GATEWAY_WATCH_TG_BOT_TOKEN, chat = env.GATEWAY_WATCH_TG_CHAT_ID;
  if (!token || !chat) return { ok: false, info: 'telegram env incomplete' };
  try {
    const r = await fetchImpl(`https://api.telegram.org/bot${token}/sendMessage`, {
      method: 'POST', body: new URLSearchParams({ chat_id: chat, text: text.slice(0, 4000) }), signal: AbortSignal.timeout(20000) });
    return { ok: r.status === 200, info: `tg http ${r.status}` };
  } catch (e) { return { ok: false, info: `tg send failed (${e.cause?.code || e.name})` }; }
}

// Alert policy.  Hard failures (no_cookies / expired / decrypt) alert at once, at most once per ALERT_EVERY_MS for the same kind.
// Soft failures (cookiecloud_down / transient) alert only after SOFT_AFTER consecutive failing runs.  A success after an alerted
// failure sends one recovery message.  state = {fails: n, kind, alertedAt, alertedKind}.
export const ALERT_EVERY_MS = 20 * 3600 * 1000, SOFT_AFTER = 3;
const FIX = {
  no_cookies: '修复：在 Edge 的 CookieCloud 扩展里把 modelscope.cn 加进同步域名，并在 Edge 里登录魔搭（www.modelscope.cn），然后手动同步一次。',
  expired: '修复：魔搭登录已过期，请在 Edge 里重新登录魔搭，并等 CookieCloud 同步（或手动同步一次）。',
  decrypt: '修复：CookieCloud 的 uuid/密码与容器里的不一致（MoviePilot 的 COOKIECLOUD_KEY / PASSWORD 改过？），请更新 ms/cookiecloud.json。',
  cookiecloud_down: '检查：MoviePilot 的 CookieCloud 服务（192.168.5.232:19970）是否在运行。',
  transient: '检查：NAS 到 modelscope.cn 的网络。',
};
export function decideAlert(state, result, nowMs = Date.now()) {
  const s = { fails: 0, kind: null, alertedAt: 0, alertedKind: null, ...(state || {}) };
  if (result.ok) {
    const recovered = s.alertedKind !== null;
    return { send: recovered ? `✅ 魔搭每日登录已恢复（${result.detail}）` : null, state: { fails: 0, kind: null, alertedAt: 0, alertedKind: null } };
  }
  const fails = (s.kind === result.kind ? s.fails : 0) + 1;
  const hard = ['no_cookies', 'expired', 'decrypt'].includes(result.kind);
  const due = hard ? true : fails >= SOFT_AFTER;
  const fresh = s.alertedKind !== result.kind || nowMs - s.alertedAt >= ALERT_EVERY_MS;
  const send = due && fresh ? `⚠️ 魔搭每日登录失败：${result.kind}\n${result.detail}\n${FIX[result.kind] || ''}` : null;
  return { send, state: { fails, kind: result.kind, alertedAt: send ? nowMs : s.alertedAt, alertedKind: send ? result.kind : s.alertedKind } };
}

// one daily login cycle: returns the login result and persists/sends alerts; never throws
export async function runLogin({ cfgPath, tgEnvPath, statePath, fetchImpl = fetch, nowMs = Date.now(), log = () => {} }) {
  let cfg;
  try { cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8')); } catch (e) { log(`LOGIN skipped: cannot read ${cfgPath} (${e.code || e.message})`); return null; }
  const result = await loginOnce(cfg, fetchImpl, nowMs / 1000);
  let state = {};
  try { state = JSON.parse(fs.readFileSync(statePath, 'utf8')); } catch { /* first run */ }
  const d = decideAlert(state, result, nowMs);
  log(`LOGIN kind=${result.kind} ok=${result.ok} ${result.detail}${result.cookies ? ` cookies=${result.cookies}` : ''}${result.syncedAt ? ` cookiecloud_update=${result.syncedAt}` : ''}`);
  if (d.send) {
    let r;
    try { r = await sendTelegram(loadEnvFile(tgEnvPath), d.send, fetchImpl); } catch (e) { r = { ok: false, info: `telegram env unreadable (${e.code || e.message})` }; }
    log(`ALERT ${r.ok ? 'sent' : 'NOT sent'} (${r.info})`);
    if (!r.ok) d.state = { ...d.state, alertedAt: state.alertedAt || 0, alertedKind: state.alertedKind || null };   // retry next run
  }
  try { fs.writeFileSync(statePath, JSON.stringify(d.state)); } catch (e) { log(`WARN cannot write state (${e.code || e.message})`); }
  return result;
}
