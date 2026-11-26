#!/usr/bin/env node
// ModelScope daily "login" keeper for the creditdaddy container (runs next to the daemon, shares nothing with it).
//
// What it does: a few times per day it calls ModelScope's openapi magicube-balance endpoint with the Access Token
// (the only ModelScope endpoint that accepts the token; the session API users/login/info answers 401 to a token),
// logs the balance and the change since the previous call, and warns when the balance did not look refreshed.
// WHETHER a token-only call triggers the daily 200+50 magicube grant is NOT established - the log lines (balance_before/after)
// are what tells us.  The token is read from a file (MS_TOKEN_FILE), never from argv/env, and never printed.
//
// Daily login (added 2026-10-11): modelscope-login.js, config /run/cookiecloud.json + /run/gw_tg.env + /state; alerts go to Telegram.
// Env: MS_TOKEN_FILE (default /run/modelscope.token)  MS_BASE (default https://www.modelscope.cn)
//      MS_TIMES (default "00:10,06:10,12:10,18:10", Asia/Shanghai wall clock = container TZ)  MS_ONCE=1 run once and exit
import fs from 'node:fs';
import { runLogin } from './modelscope-login.js';

const TOKEN_FILE = process.env.MS_TOKEN_FILE || '/run/modelscope.token';
const BASE = (process.env.MS_BASE || 'https://www.modelscope.cn').replace(/\/$/, '');
const TIMES = (process.env.MS_TIMES || '00:10,06:10,12:10,18:10').split(',').map((s) => s.trim()).filter(Boolean);
const CC_CFG = process.env.MS_CC_CONFIG || '/run/cookiecloud.json';      // {host, uuid, password} of the owner's CookieCloud
const TG_ENV = process.env.MS_TG_ENV || '/run/gw_tg.env';               // same file the agy Telegram bot uses (pt_tasks/.gw_tg.env)
const LOGIN_STATE = process.env.MS_LOGIN_STATE || '/state/login.json';
const TAG = '[MODELSCOPE]';
const p2 = (n) => String(n).padStart(2, '0');
const stamp = () => { const d = new Date(); return `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())} ${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}`; };
const log = (...a) => console.log(`[${stamp()}]`, TAG, ...a);

export function scrub(text, token) {
  let s = String(text ?? '');
  if (token) s = s.split(token).join('<token>');
  return s.replace(/ms-[0-9a-f-]{20,}/gi, '<token>');
}

export function parseBalance(body) {
  let j;
  try { j = JSON.parse(body); } catch { return { ok: false, reason: 'non-json' }; }
  const d = j && j.data;
  if (!j || j.success !== true || !d || typeof d.available_balance !== 'number') return { ok: false, reason: 'unexpected-shape' };
  return { ok: true, available: d.available_balance, total: d.total_balance, frozen: d.frozen_amount };
}

export function nextRun(now, times) {
  // earliest HH:MM strictly after `now` (local time), today or tomorrow
  const cands = [];
  for (const t of times) {
    const m = /^(\d{1,2}):(\d{2})$/.exec(t);
    if (!m) continue;
    for (const day of [0, 1]) {
      const d = new Date(now); d.setDate(d.getDate() + day); d.setHours(+m[1], +m[2], 0, 0);
      if (d > now) cands.push(d);
    }
  }
  cands.sort((a, b) => a - b);
  return cands[0] || null;
}

let last = null;
export async function once(fetchImpl = fetch) {
  let token;
  try { token = fs.readFileSync(TOKEN_FILE, 'utf8').trim(); } catch (e) { log(`ERROR cannot read token file ${TOKEN_FILE}: ${e.code || e.message}`); return false; }
  if (!/^ms-[0-9a-f-]{20,}$/i.test(token)) { log('ERROR token file does not hold a ModelScope token (ms-...)'); return false; }
  let res, body;
  try {
    res = await fetchImpl(`${BASE}/openapi/v1/magicubes/balance`, { headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(20000) });
    body = await res.text();
  } catch (e) { log(`WARN request failed: ${scrub(e.cause?.code || e.message, token)}`); return false; }
  if (res.status !== 200) { log(`WARN HTTP ${res.status} ${scrub(body, token).slice(0, 160)}`); return false; }
  const b = parseBalance(body);
  if (!b.ok) { log(`WARN balance response not understood (${b.reason}): ${scrub(body, token).slice(0, 160)}`); return false; }
  const delta = last === null ? 'n/a' : (b.available - last >= 0 ? '+' : '') + (b.available - last);
  log(`OK balance_before=${last === null ? 'n/a' : last} balance_after=${b.available} delta=${delta} frozen=${b.frozen}`);
  last = b.available;
  return true;
}

// one cycle = daily login through the CookieCloud session cookies (skipped when no config), then the token balance reading
export async function cycle() {
  const r = await runLogin({ cfgPath: CC_CFG, tgEnvPath: TG_ENV, statePath: LOGIN_STATE, log });
  if (r) await new Promise((res) => setTimeout(res, 3000));   // let the grant land before reading the balance
  return once();
}

async function main() {
  if (process.env.MS_ONCE === '1') { process.exit((await cycle()) ? 0 : 1); }
  log(`started; token file ${TOKEN_FILE}; times ${TIMES.join(',')}`);
  setTimeout(() => { cycle(); }, 60_000);  // first reading shortly after start
  for (;;) {
    const n = nextRun(new Date(), TIMES);
    if (!n) { log('ERROR no valid MS_TIMES; exiting'); process.exit(2); }
    await new Promise((r) => setTimeout(r, n - new Date()));
    await cycle();
  }
}

if (process.argv[1] && import.meta.url === new URL(`file://${process.argv[1]}`).href) main();
