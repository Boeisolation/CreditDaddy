/**
 * ModelScope 会话刷新（CookieCloud → creditdaddy 内置 cookie-sites）
 *
 * 仅做凭据刷新：从 CookieCloud 取 modelscope.cn 会话 cookie，POST 给新版
 * creditdaddy 的 /api/cookie-sites/modelscope/capture。不签到、不通知、不读余额。
 * 必须从容器内执行（面板 API 拒绝非本机请求）。
 */
import fs from 'node:fs';
import crypto from 'node:crypto';

const CC_FILE = process.env.COOKIECLOUD_FILE || '/run/cookiecloud.json';
const API = process.env.CREDITDADDY_API || 'http://127.0.0.1:47860';
const SITE = process.env.CD_SITE || 'modelscope';

function evpKdf(pass, salt, keyLen, ivLen) {
  let d = Buffer.alloc(0);
  let prev = Buffer.alloc(0);
  while (d.length < keyLen + ivLen) {
    prev = crypto.createHash('md5').update(Buffer.concat([prev, Buffer.from(pass), salt])).digest();
    d = Buffer.concat([d, prev]);
  }
  return [d.subarray(0, keyLen), d.subarray(keyLen, keyLen + ivLen)];
}

async function main() {
  const cfg = JSON.parse(fs.readFileSync(CC_FILE, 'utf8'));
  const host = String(cfg.host).replace(/\/+$/, '');

  const res = await fetch(host + '/get/' + encodeURIComponent(cfg.uuid), { signal: AbortSignal.timeout(25000) });
  if (!res.ok) throw new Error('cookiecloud HTTP ' + res.status);
  const body = await res.json();
  if (!body || !body.encrypted) throw new Error('cookiecloud response missing encrypted field');

  const buf = Buffer.from(body.encrypted, 'base64');
  if (buf.subarray(0, 8).toString() !== 'Salted__') throw new Error('cookiecloud payload not OpenSSL salted format');

  const pass = crypto.createHash('md5').update(`${cfg.uuid}-${cfg.password}`).digest('hex').substring(0, 16);
  const [key, iv] = evpKdf(pass, buf.subarray(8, 16), 32, 16);
  const dec = crypto.createDecipheriv('aes-256-cbc', key, iv);
  const data = JSON.parse(Buffer.concat([dec.update(buf.subarray(16)), dec.final()]).toString('utf8'));

  const cd = data.cookie_data || {};
  const domains = Object.keys(cd).filter((x) => /modelscope\.cn$/i.test(x));
  const parts = [];
  for (const dm of domains) {
    for (const c of cd[dm] || []) {
      if (c && c.name && typeof c.value === 'string') parts.push(c.name + '=' + c.value);
    }
  }
  if (!parts.length) throw new Error('no modelscope cookies in cookiecloud (' + Object.keys(cd).length + ' domains)');

  const up = await fetch(`${API}/api/cookie-sites/${SITE}/capture`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ cookie: parts.join('; ') }),
    signal: AbortSignal.timeout(35000),
  });
  const txt = await up.text();
  if (!up.ok) throw new Error('capture HTTP ' + up.status + ' ' + txt.slice(0, 200));
  console.log(`[${new Date().toISOString()}] OK cookies=${parts.length} ${txt.slice(0, 140)}`);
}

main().catch((e) => {
  console.error(`[${new Date().toISOString()}] FAIL ${e.message}`);
  process.exit(1);
});