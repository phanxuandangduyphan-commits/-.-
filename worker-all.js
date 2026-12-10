// ===== TÀI KHOẢN ADMIN (file riêng, chỉ nằm trên server) =====
// Mỗi dòng là 1 tài khoản. Sửa xong chạy lại:  wrangler deploy
// Xóa 1 dòng = tài khoản đó mất quyền ngay; đổi mật khẩu = các phiên cũ bị đăng xuất.
const ADMINS = [
  { username: "admin", password: "adminpxdduy" },;

// PDuy key API + Scan rương/túi — Cloudflare Worker + D1
// - Mọi truy vấn SQL dùng .bind() (tham số hoá) => không SQL injection
// - Key chỉ lưu dạng HMAC-SHA256 có PEPPER => lộ DB cũng không lấy được key
// - Giới hạn tốc độ theo IP/thiết bị, lỗi chung chung => không dò/cào key
const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const b64u = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64 = s => atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4));
const hmac = async (secret, msg) => crypto.subtle.sign('HMAC', await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']), enc.encode(msg));
const teq = (a, b) => { if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0 };
const sign = async (env, o) => { const p = b64u(enc.encode(JSON.stringify(o))); return p + '.' + b64u(await hmac(env.SESSION_SECRET, p)) };
async function unsign(env, t) {
  if (typeof t !== 'string' || t.length > 600) return null; const [p, s] = t.split('.'); if (!p || !s) return null;
  if (!teq(b64u(await hmac(env.SESSION_SECRET, p)), s)) return null;
  try { const o = JSON.parse(unb64(p)); return o.exp > Date.now() ? o : null } catch { return null }
}
const KEYRE = /^[A-Z0-9-]{8,40}$/, DEVRE = /^[A-Za-z0-9_-]{8,80}$/, DAY = 864e5;
const normKey = k => String(k || '').toUpperCase().replace(/\s+/g, '');
const keyHash = async (env, k) => hex(await hmac(env.PEPPER, 'key:' + k));
const devHash = async (env, d) => hex(await hmac(env.PEPPER, 'dev:' + d)).slice(0, 32);
// Tự xóa key hết hạn (và thiết bị của key đó) + dọn bảng rate
async function purge(env) {
  const now = Date.now();
  await env.DB.batch([
    env.DB.prepare('DELETE FROM devices WHERE key_id IN (SELECT id FROM keys WHERE expires_at IS NOT NULL AND expires_at<=?)').bind(now),
    env.DB.prepare('DELETE FROM keys WHERE expires_at IS NOT NULL AND expires_at<=?').bind(now),
    env.DB.prepare('DELETE FROM rate WHERE reset_at<=?').bind(now)
  ]);
}
const ALPHA = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function genKey() { const r = crypto.getRandomValues(new Uint8Array(16)); const c = [...r].map(x => ALPHA[x & 31]).join(''); return 'KEY-' + c.match(/.{4}/g).join('-') }

async function blocked(env, k, max) { const r = await env.DB.prepare('SELECT n,reset_at FROM rate WHERE k=?').bind(k).first(); return !!(r && r.reset_at > Date.now() && r.n >= max) }
async function hit(env, k, win) {
  const now = Date.now();
  await env.DB.prepare('INSERT INTO rate(k,n,reset_at) VALUES(?,1,?) ON CONFLICT(k) DO UPDATE SET n=CASE WHEN reset_at<=? THEN 1 ELSE n+1 END, reset_at=CASE WHEN reset_at<=? THEN ? ELSE reset_at END')
    .bind(k, now + win, now, now, now + win).run();
}
const cors = env => ({ 'Access-Control-Allow-Origin': env.ALLOW_ORIGIN || '*', 'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Device-Id', 'Access-Control-Allow-Methods': 'GET,POST,PATCH,PUT,DELETE,OPTIONS', 'Access-Control-Max-Age': '86400' });
const out = (env, o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...cors(env) } });
async function body(req, max = 4000) { const t = await req.text(); if (t.length > max) throw 0; try { const j = JSON.parse(t || '{}'); return j && typeof j === 'object' ? j : {} } catch { throw 0 } }
const int = (v, lo, hi, d) => { const n = Math.floor(Number(v)); return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : d };
const str = (v, n) => String(v == null ? '' : v).slice(0, n);
const url = v => { v = str(v, 300).trim(); return /^https?:\/\/[^\s<>"']+$/i.test(v) ? v : '' };

const hh = async (env, v) => hex(await hmac(env.SESSION_SECRET, 'cred:' + v));
// ---- Tài khoản CTV lưu trong D1 (tạo / xóa từ trang admin, không cần deploy lại) ----
let ctvReady = false, keyOwnerReady = false;
async function ensureKeyOwner(env) {
  if (keyOwnerReady) return;
  try { await env.DB.prepare('ALTER TABLE keys ADD COLUMN owner_ctv TEXT').run() } catch (_) { /* cột đã tồn tại */ }
  keyOwnerReady = true;
}
async function ensureCtv(env) {
  if (ctvReady) return;
  await env.DB.prepare('CREATE TABLE IF NOT EXISTS ctv(username TEXT PRIMARY KEY, pw_hash TEXT NOT NULL, created_at INTEGER NOT NULL)').run();
  ctvReady = true;
}
const ctvPw = (env, pw) => hh(env, 'ctvpw:' + pw);
// Admin CHÍNH = tài khoản ĐẦU TIÊN trong ADMINS; chỉ tài khoản này được tạo / xóa CTV
async function isMain(env, req) {
  const m = /^Bearer (.+)$/.exec(req.headers.get('Authorization') || ''), t = m && await unsign(env, m[1]), a = ADMINS[0];
  return !!(t && t.adm === 1 && !t.c && a && t.u === a.username && teq(String(t.v), (await hh(env, 'pw:' + a.password)).slice(0, 16)));
}
const CTVRE = /^[a-z0-9_.-]{3,30}$/;
async function adminOK(env, req) {
  const m = /^Bearer (.+)$/.exec(req.headers.get('Authorization') || ''), t = m && await unsign(env, m[1]);
  if (!(t && t.adm === 1)) return false;
  if (t.c === 1) { // phiên của tài khoản CTV: xóa tài khoản / đổi mật khẩu => vô hiệu ngay
    await ensureCtv(env);
    const r = await env.DB.prepare('SELECT pw_hash FROM ctv WHERE username=?').bind(String(t.u)).first();
    return r && teq(String(t.v), r.pw_hash.slice(0, 16)) ? 'ctv' : false;
  }
  // Duyệt mọi tài khoản cùng username (cho phép trùng tên, khác mật khẩu); xóa / đổi mật khẩu trong admins.js => phiên cũ vô hiệu
  let ok = false;
  for (const a of ADMINS) {
    if (a.username === t.u && teq(String(t.v), (await hh(env, 'pw:' + a.password)).slice(0, 16))) ok = a.role === 'ctv' ? 'ctv' : 'admin';
  }
  return ok;
}

// =====================================================================
//  SCAN RƯƠNG / TÚI  (port từ tiktok-ruong-tui-scanner: Python -> Cloudflare Worker)
//  - Cron mỗi phút quét 1 lô kênh (xoay vòng), đọc room info công khai của TikTok
//  - Lọc theo xu / ratio / người xem / loại / level, lưu D1, báo Telegram
//  - D1 free: tối đa 50 truy vấn + 50 subrequest / lần chạy => tick được gom batch
// =====================================================================
const DEFAULT_SEEDS = ['tiktok','shopee_vn','tiktokshop_vn','tiktoklive_vietnam','vohoainam','thuytop1','phamthoai','trungquan','hoaiphuong','linhngocdam','bichphuong','chi_pu','diemhang','quynhanh','maianh','sontungmtp','hoangthuytien','mytam','baongoc','khanhlinh','nhungtiktok','hangduck','lebaokhanh','ngocchau','thuquynh','vietphuong','gialinh','kimngan','thanhthao','nganha','lanphuong','huonggiang','minhhang','thuha','phuongly','mai_phuong','tuyetlan','ngocdiep','kimbinh','lananh','hoangyen'];
const SCAN_DEF = { enabled: true, minCoins: 0, minRatio: 0, minViewers: 0, types: ['ruong', 'tui'], levels: [], batch: 15, repoll: 6, tgEnabled: false, tgToken: '', tgChat: '', seeds: DEFAULT_SEEDS };
const TT_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';
const TGTOK = /^\d{5,15}:[A-Za-z0-9_-]{20,60}$/, TGCHAT = /^(-?\d{3,20}|@[A-Za-z0-9_]{4,40})$/;

function normSeed(v) {
  v = String(v || '').trim(); if (!v) return '';
  if (v.includes('://') || /tiktok\.com/i.test(v)) {
    v = v.split('?')[0].split('#')[0].replace(/\/+$/, '');
    v = v.includes('@') ? v.split('@').slice(1).join('@') : v.split('/').pop();
    v = v.split('/')[0];
  }
  return v.replace(/^@+/, '').replace(/[^A-Za-z0-9._-]/g, '').slice(0, 40);
}
const parseSeeds = raw => [...new Set((Array.isArray(raw) ? raw : String(raw || '').split(/[\n,;]+/)).map(normSeed).filter(Boolean))].slice(0, 300);
const toInt = (v, d = 0) => { const n = Math.floor(Number(v)); return Number.isFinite(n) ? n : d };
const firstUrl = img => { if (!img) return ''; if (typeof img === 'string') return img; const u = img.url_list || img.urlList || []; return u[0] || img.url || '' };

async function ttJson(url, ref) {
  try {
    const r = await fetch(url, { headers: { 'User-Agent': TT_UA, 'Referer': ref, 'Accept': 'application/json, text/plain, */*' }, signal: AbortSignal.timeout(8000) });
    if (!r.ok) return null; return await r.json();
  } catch { return null }
}
async function ttRoomId(u) {
  const q = new URLSearchParams({ uniqueId: u, sourceType: '54', aid: '1988', app_language: 'vi-VN', app_name: 'tiktok_web', device_platform: 'web_pc', region: 'VN', priority_region: 'VN' });
  const j = await ttJson('https://www.tiktok.com/api-live/user/room/?' + q, 'https://www.tiktok.com/@' + u);
  const us = (j && j.data && j.data.user) || {}, id = us.roomId || us.room_id;
  return id && String(id) !== '0' ? String(id) : null;
}
async function ttRoomInfo(id) {
  const q = new URLSearchParams({ aid: '1988', room_id: id, app_language: 'vi-VN', app_name: 'tiktok_web', device_platform: 'web_pc', region: 'VN' });
  const j = await ttJson('https://webcast.tiktok.com/webcast/room/info/?' + q, 'https://www.tiktok.com/');
  return j && (j.data && typeof j.data === 'object' ? j.data : null);
}
function parsePrizes(info) {
  const out = [], now = Math.floor(Date.now() / 1000);
  const tb = info.treasure_box_data || info.treasureBoxData;
  const mk = (kind, o, level) => {
    const coins = toInt(o.coins || o.coin_count || o.diamond), win = toInt(o.can_open || o.winners || o.user_count), ts = toInt(o.timestamp || o.open_time);
    const open = ts > 1e12 ? Math.floor(ts / 1000) : ts;
    if (coins > 0) out.push({ kind, coins, winners: win, ratio: win > 0 ? Math.round(coins / win * 100) / 100 : 0, level: level != null && level >= 0 ? level : null, open_ts: open || now + 60 });
  };
  if (tb && typeof tb === 'object') mk('ruong', tb, null);
  const goody = [];
  for (const [k, v] of Object.entries(info)) { const lk = k.toLowerCase(); if ((lk.includes('goody') || lk.includes('lucky_bag') || lk.includes('luckybag')) && v && typeof v === 'object') goody.push(v) }
  if (tb && typeof tb === 'object' && ['level', 'goody_bag', 'business_type', 'bag_level'].some(x => x in tb)) goody.push(tb);
  for (const g of goody) mk('tui', g, toInt(g.level != null ? g.level : g.bag_level, -1));
  const seen = new Set();
  return out.filter(p => { const k = [p.kind, p.coins, p.winners, p.open_ts].join('|'); if (seen.has(k)) return false; seen.add(k); return true });
}
function roomSummary(info, uid) {
  const o = info.owner || {}, st = info.stats || {}, u = o.unique_id || uid;
  return { room_id: String(info.id_str || info.id || ''), unique_id: u, nickname: o.nickname || u, avatar: firstUrl(o.avatar_thumb || o.avatar_medium), title: String(info.title || '').slice(0, 120), viewers: toInt(info.user_count || st.total_user), link: 'https://www.tiktok.com/@' + u + '/live' };
}
async function getScan(env) {
  const rows = (await env.DB.prepare("SELECT k,v FROM settings WHERE k IN ('scan','scan_state')").all()).results || [], m = {};
  rows.forEach(r => { try { m[r.k] = JSON.parse(r.v) } catch { } });
  return { S: { ...SCAN_DEF, ...(m.scan || {}) }, state: m.scan_state || { cursor: 0, last: 0 } };
}
const putSetting = (env, k, o) => env.DB.prepare('INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').bind(k, JSON.stringify(o));
function tgText(d) {
  const t = d.open_ts ? new Date(d.open_ts * 1000).toLocaleTimeString('vi-VN', { timeZone: 'Asia/Ho_Chi_Minh', hour12: false }) : '';
  return [(d.kind === 'ruong' ? '🎁 RƯƠNG' : '👜 TÚI') + ' MỚI — ' + (d.nickname || d.unique_id), '👤 @' + d.unique_id,
    '🪙 ' + d.coins.toLocaleString('en-US') + ' xu  ·  👥 ' + (d.winners || '?') + ' suất  ·  ⚖️ ratio ' + d.ratio,
    d.level != null ? '🏷️ Level ' + d.level : '', t ? '⏰ Mở lúc ' + t : '', d.viewers ? '👀 ' + d.viewers.toLocaleString('en-US') + ' người xem' : '', '🔗 ' + d.link].filter(Boolean).join('\n');
}
async function tgSend(token, chat, text) {
  try {
    const r = await fetch('https://api.telegram.org/bot' + token + '/sendMessage', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ chat_id: chat, text }), signal: AbortSignal.timeout(8000) });
    const j = await r.json().catch(() => ({})); return { ok: !!j.ok, status: r.status, error: j.description || '' };
  } catch (e) { return { ok: false, status: 0, error: 'Không kết nối được Telegram' } }
}

async function scanTick(env, force) {
  const { S, state } = await getScan(env);
  const now = Date.now(), logs = [], L = (l, m) => logs.push([now, l, String(m).slice(0, 300)]);
  const seeds = S.seeds, res = { ok: true, scanned: 0, live: 0, found: 0 };
  if (!seeds.length && !force) return res;
  if (!seeds.length) { L('warn', 'Chưa có kênh nào để quét. Thêm kênh trong Admin.'); await env.DB.prepare('INSERT INTO scan_logs(ts,level,msg) VALUES(?,?,?)').bind(...logs[0]).run(); return { ...res, error: 'Chưa có kênh nào.' } }
  const batch = Math.min(18, Math.max(1, toInt(S.batch, 15))), repoll = Math.min(8, Math.max(0, toInt(S.repoll, 6)));
  const cur = ((toInt(state.cursor, 0) % seeds.length) + seeds.length) % seeds.length, picks = [];
  for (let i = 0; i < Math.min(batch, seeds.length); i++) picks.push(seeds[(cur + i) % seeds.length]);
  const win = (Math.ceil(seeds.length / batch) + 1) * 60000 + 30000;
  const [roomIds, known, recent] = await Promise.all([
    Promise.all(picks.map(async u => [u, await ttRoomId(u)])),
    env.DB.prepare('SELECT room_id,unique_id FROM scan_rooms WHERE is_live=1 AND last_seen>? ORDER BY viewers DESC LIMIT 40').bind(now - win).all(),
    env.DB.prepare('SELECT room_id,kind,coins,winners,open_ts FROM scan_det WHERE detected_at>?').bind(Math.floor(now / 1000) - 1800).all()
  ]);
  res.scanned = picks.length;
  const pickSet = new Set(picks.map(x => x.toLowerCase())), targets = [], offline = [];
  for (const [u, rid] of roomIds) { if (rid) targets.push({ u, rid }); else offline.push(u) }
  const budget = Math.max(0, 42 - picks.length - 5);
  for (const k of (known.results || [])) { if (targets.length >= budget) break; if (!pickSet.has(String(k.unique_id).toLowerCase()) && targets.filter(t => !pickSet.has(t.u.toLowerCase())).length < repoll) targets.push({ u: k.unique_id, rid: k.room_id }) }
  const infos = await Promise.all(targets.slice(0, budget).map(async t => [t, await ttRoomInfo(t.rid)]));
  const have = (recent.results || []).map(r => ({ ...r })), stm = [], news = [];
  const types = new Set(S.types || []), lv = new Set((S.levels || []).map(Number));
  for (const [t, info] of infos) {
    if (!info) { L('warn', 'Không đọc được room @' + t.u); continue }
    const sm = roomSummary(info, t.u); sm.room_id = sm.room_id || t.rid; res.live++;
    stm.push(env.DB.prepare('INSERT INTO scan_rooms(room_id,unique_id,nickname,avatar,title,viewers,is_live,last_seen,link) VALUES(?,?,?,?,?,?,1,?,?) ON CONFLICT(room_id) DO UPDATE SET nickname=excluded.nickname,avatar=excluded.avatar,title=excluded.title,viewers=excluded.viewers,is_live=1,last_seen=excluded.last_seen,link=excluded.link').bind(sm.room_id, sm.unique_id, sm.nickname, sm.avatar, sm.title, sm.viewers, now, sm.link));
    if (sm.viewers < toInt(S.minViewers, 0)) continue;
    for (const p of parsePrizes(info)) {
      if (!types.has(p.kind) || p.coins < toInt(S.minCoins, 0) || p.ratio < Number(S.minRatio || 0)) continue;
      if (p.kind === 'tui' && p.level != null && lv.size && !lv.has(p.level)) continue;
      // cùng phòng + cùng loại + giờ mở lệch <=90s => coi là CÙNG rương: chỉ cập nhật xu/suất nếu đổi
      const ex = have.find(h => h.room_id === sm.room_id && h.kind === p.kind && Math.abs(h.open_ts - p.open_ts) <= 90);
      if (ex) { if (ex.coins !== p.coins || ex.winners !== p.winners) { stm.push(env.DB.prepare('UPDATE scan_det SET coins=?,winners=?,ratio=? WHERE room_id=? AND kind=? AND open_ts=?').bind(p.coins, p.winners, p.ratio, ex.room_id, ex.kind, ex.open_ts)); ex.coins = p.coins; ex.winners = p.winners; res.updated = (res.updated || 0) + 1 } continue }
      have.push({ room_id: sm.room_id, kind: p.kind, coins: p.coins, winners: p.winners, open_ts: p.open_ts });
      const d = { ...p, room_id: sm.room_id, unique_id: sm.unique_id, nickname: sm.nickname, avatar: sm.avatar, link: sm.link, viewers: sm.viewers };
      news.push(d); stm.push(env.DB.prepare('INSERT INTO scan_det(room_id,unique_id,nickname,avatar,kind,coins,winners,ratio,level,open_ts,detected_at,link) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)').bind(d.room_id, d.unique_id, d.nickname, d.avatar, d.kind, d.coins, d.winners, d.ratio, d.level, d.open_ts, Math.floor(now / 1000), d.link));
      L('info', 'Phát hiện ' + d.kind + ' ' + d.coins + 'xu @' + d.unique_id);
    }
  }
  res.found = news.length;
  for (const u of offline.slice(0, 18)) stm.push(env.DB.prepare('UPDATE scan_rooms SET is_live=0 WHERE LOWER(unique_id)=? AND is_live=1').bind(u.toLowerCase()));
  if (S.tgEnabled && TGTOK.test(S.tgToken || '') && TGCHAT.test(S.tgChat || '')) {
    for (const d of news.slice(0, 5)) { const r = await tgSend(S.tgToken, S.tgChat, tgText(d)); L(r.ok ? 'info' : 'error', r.ok ? 'Đã gửi Telegram @' + d.unique_id : 'Telegram lỗi: ' + (r.error || r.status)); if (r.ok) stm.push(env.DB.prepare('UPDATE scan_det SET notified=1 WHERE room_id=? AND kind=? AND coins=? AND open_ts=?').bind(d.room_id, d.kind, d.coins, d.open_ts)) }
  }
  L('info', 'Quét ' + picks.length + ' kênh → ' + res.live + ' LIVE · ' + news.length + ' rương/túi mới');
  stm.push(putSetting(env, 'scan_state', { cursor: (cur + picks.length) % seeds.length, last: now, scanned: res.scanned, live: res.live, found: res.found }));
  for (const g of logs) stm.push(env.DB.prepare('INSERT INTO scan_logs(ts,level,msg) VALUES(?,?,?)').bind(...g));
  stm.push(env.DB.prepare('DELETE FROM scan_logs WHERE id NOT IN (SELECT id FROM scan_logs ORDER BY id DESC LIMIT 300)'));
  stm.push(env.DB.prepare('DELETE FROM scan_det WHERE detected_at<?').bind(Math.floor(now / 1000) - 86400));
  stm.push(env.DB.prepare('DELETE FROM scan_rooms WHERE last_seen<?').bind(now - 86400000));
  await env.DB.batch(stm);
  return res;
}
// ===== NHẬN KẾT QUẢ TỪ app.py (GitHub Actions): tự tìm kênh LIVE, không cần nhập username =====
async function ingestRooms(env, rooms) {
  const { S, state } = await getScan(env);
  const res = { ok: true, rooms: 0, found: 0, updated: 0 };
  if (!S.enabled) return { ...res, disabled: true };
  const now = Date.now(), ns = Math.floor(now / 1000), logs = [], L = (l, m) => logs.push([now, l, String(m).slice(0, 300)]);
  const recent = await env.DB.prepare('SELECT room_id,kind,coins,winners,open_ts FROM scan_det WHERE detected_at>?').bind(ns - 1800).all();
  const have = (recent.results || []).map(r => ({ ...r })), stm = [], news = [];
  const types = new Set(S.types || []), lv = new Set((S.levels || []).map(Number));
  for (const r of rooms.slice(0, 150)) {
    const rid = String((r && r.room_id) || ''), uid = String((r && r.unique_id) || '');
    if (!/^\d{5,25}$/.test(rid) || !/^[A-Za-z0-9_.]{1,50}$/.test(uid)) continue;
    const av = String(r.avatar || '');
    const sm = { room_id: rid, unique_id: uid, nickname: str(r.nickname, 60) || uid, avatar: /^https:\/\/[^\s<>"']{1,700}$/.test(av) ? av : '', title: str(r.title, 120), viewers: int(r.viewers, 0, 1e9, 0), link: 'https://www.tiktok.com/@' + uid + '/live' };
    res.rooms++;
    stm.push(env.DB.prepare('INSERT INTO scan_rooms(room_id,unique_id,nickname,avatar,title,viewers,is_live,last_seen,link) VALUES(?,?,?,?,?,?,1,?,?) ON CONFLICT(room_id) DO UPDATE SET nickname=excluded.nickname,avatar=excluded.avatar,title=excluded.title,viewers=excluded.viewers,is_live=1,last_seen=excluded.last_seen,link=excluded.link').bind(sm.room_id, sm.unique_id, sm.nickname, sm.avatar, sm.title, sm.viewers, now, sm.link));
    if (sm.viewers < toInt(S.minViewers, 0)) continue;
    for (const q of (Array.isArray(r.prizes) ? r.prizes : []).slice(0, 4)) {
      const kind = q && (q.kind === 'tui' || q.kind === 'ruong') ? q.kind : '', coins = int(q && q.coins, 0, 1e12, 0), winners = int(q && q.winners, 0, 1e9, 0);
      if (!kind || coins <= 0) continue;
      const p = { kind, coins, winners, ratio: winners > 0 ? Math.round(coins / winners * 100) / 100 : 0, level: q.level == null ? null : int(q.level, 0, 1000, 0), open_ts: int(q.open_ts, 0, 4e9, 0) || ns + 60 };
      if (!types.has(p.kind) || p.coins < toInt(S.minCoins, 0) || p.ratio < Number(S.minRatio || 0)) continue;
      if (p.kind === 'tui' && p.level != null && lv.size && !lv.has(p.level)) continue;
      const ex = have.find(h => h.room_id === sm.room_id && h.kind === p.kind && Math.abs(h.open_ts - p.open_ts) <= 90);
      if (ex) { if (ex.coins !== p.coins || ex.winners !== p.winners) { stm.push(env.DB.prepare('UPDATE scan_det SET coins=?,winners=?,ratio=? WHERE room_id=? AND kind=? AND open_ts=?').bind(p.coins, p.winners, p.ratio, ex.room_id, ex.kind, ex.open_ts)); ex.coins = p.coins; ex.winners = p.winners; res.updated++ } continue }
      have.push({ room_id: sm.room_id, kind: p.kind, coins: p.coins, winners: p.winners, open_ts: p.open_ts });
      const d = { ...p, room_id: sm.room_id, unique_id: sm.unique_id, nickname: sm.nickname, avatar: sm.avatar, link: sm.link, viewers: sm.viewers };
      news.push(d); stm.push(env.DB.prepare('INSERT INTO scan_det(room_id,unique_id,nickname,avatar,kind,coins,winners,ratio,level,open_ts,detected_at,link) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)').bind(d.room_id, d.unique_id, d.nickname, d.avatar, d.kind, d.coins, d.winners, d.ratio, d.level, d.open_ts, ns, d.link));
      L('info', 'app.py: ' + d.kind + ' ' + d.coins + 'xu @' + d.unique_id);
    }
  }
  res.found = news.length;
  if (S.tgEnabled && TGTOK.test(S.tgToken || '') && TGCHAT.test(S.tgChat || '')) {
    for (const d of news.slice(0, 5)) { const r = await tgSend(S.tgToken, S.tgChat, tgText(d)); L(r.ok ? 'info' : 'error', r.ok ? 'Đã gửi Telegram @' + d.unique_id : 'Telegram lỗi: ' + (r.error || r.status)); if (r.ok) stm.push(env.DB.prepare('UPDATE scan_det SET notified=1 WHERE room_id=? AND kind=? AND coins=? AND open_ts=?').bind(d.room_id, d.kind, d.coins, d.open_ts)) }
  }
  L('info', 'app.py gửi ' + res.rooms + ' phòng LIVE → ' + news.length + ' rương/túi mới');
  stm.push(putSetting(env, 'scan_state', { ...state, last: now, scanned: res.rooms, live: res.rooms, found: res.found, src: 'app.py' }));
  for (const g of logs) stm.push(env.DB.prepare('INSERT INTO scan_logs(ts,level,msg) VALUES(?,?,?)').bind(...g));
  stm.push(env.DB.prepare('DELETE FROM scan_logs WHERE id NOT IN (SELECT id FROM scan_logs ORDER BY id DESC LIMIT 300)'));
  stm.push(env.DB.prepare('DELETE FROM scan_det WHERE detected_at<?').bind(ns - 86400));
  stm.push(env.DB.prepare('DELETE FROM scan_rooms WHERE last_seen<?').bind(now - 86400000));
  await env.DB.batch(stm);
  return res;
}
const publicScan = S => ({ enabled: !!S.enabled, minCoins: S.minCoins, minRatio: S.minRatio, minViewers: S.minViewers, types: S.types, levels: S.levels, batch: S.batch, repoll: S.repoll, tgEnabled: !!S.tgEnabled, tgTokenSet: !!S.tgToken, tgChat: S.tgChat, seeds: S.seeds });
async function liveList(env) {
  const now = Date.now(), ns = Math.floor(now / 1000);
  const r = await env.DB.prepare('SELECT d.id,d.room_id,d.unique_id,d.nickname,d.avatar,d.kind,d.coins,d.winners,d.ratio,d.level,d.open_ts,d.detected_at,d.link,COALESCE(r.viewers,0) viewers,COALESCE(r.title,\'\') title FROM scan_det d LEFT JOIN scan_rooms r ON r.room_id=d.room_id WHERE d.detected_at>? AND d.open_ts>? ORDER BY d.open_ts ASC LIMIT 200').bind(ns - 900, ns - 120).all();
  return r.results || [];
}

export default {
  async scheduled(ev, env, ctx) { ctx.waitUntil(Promise.all([purge(env), scanTick(env, false).catch(() => 0)])) }, // cron mỗi phút: xóa key hết hạn + quét rương/túi
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors(env) });
    const u = new URL(req.url), p = u.pathname, ip = req.headers.get('CF-Connecting-IP') || 'x';
    // ---- ẨN API: chỉ nhận request từ chính website; mở thẳng URL / cào bằng script => 404 ----
    if (p.startsWith('/api/')) {
      const org = req.headers.get('Origin'), allow = env.ALLOW_ORIGIN;
      const bad = (req.headers.get('Sec-Fetch-Mode') === 'navigate')
        || (org && allow && allow !== '*' && org !== allow)
        || (!org && req.headers.get('Sec-Fetch-Site') === 'none');
      if (bad) return new Response('Not found', { status: 404 });
    }
    try {
      // ---------- PUBLIC ----------
      if (p === '/api/site' && req.method === 'GET') {
        const r = await env.DB.prepare('SELECT v FROM settings WHERE k=?').bind('site').first();
        return out(env, r ? JSON.parse(r.v) : {});
      }
      if (p === '/api/activate' && req.method === 'POST') {
        const b = await body(req), key = normKey(b.key), dev = String(b.deviceId || '');
        if (await blocked(env, 'act:' + ip, 8)) return out(env, { ok: false, error: 'Thử quá nhiều lần.', remainingSeconds: 600 }, 429);
        if (!KEYRE.test(key) || !DEVRE.test(dev)) { await hit(env, 'act:' + ip, 600000); return out(env, { ok: false, error: 'KEY không hợp lệ hoặc không thể kích hoạt.' }, 400) }
        await purge(env);
        const row = await env.DB.prepare('SELECT * FROM keys WHERE key_hash=?').bind(await keyHash(env, key)).first();
        if (!row || row.revoked) {
          await hit(env, 'act:' + ip, 600000);
          const r = await env.DB.prepare('SELECT n FROM rate WHERE k=?').bind('act:' + ip).first();
          return out(env, { ok: false, error: 'KEY không hợp lệ hoặc không thể kích hoạt.', remaining: Math.max(0, 8 - (r ? r.n : 0)) }, 400);
        }
        const now = Date.now(); let act = row.activated_at, exp = row.expires_at;
        if (!act) { act = now; exp = row.duration_days > 0 ? now + row.duration_days * DAY : null; await env.DB.prepare('UPDATE keys SET activated_at=?,expires_at=? WHERE id=?').bind(act, exp, row.id).run() }
        if (exp && exp <= now) return out(env, { ok: false, error: 'KEY đã hết hạn.' }, 403);
        const dh = await devHash(env, dev);
        const has = await env.DB.prepare('SELECT 1 x FROM devices WHERE key_id=? AND device_hash=?').bind(row.id, dh).first();
        if (!has) { // thêm thiết bị CHỈ KHI chưa vượt giới hạn (1 câu lệnh nguyên tử, chống kích hoạt song song)
          const ins = await env.DB.prepare('INSERT OR IGNORE INTO devices(key_id,device_hash,first_seen) SELECT ?,?,? WHERE (SELECT COUNT(*) FROM devices WHERE key_id=?)<?').bind(row.id, dh, now, row.id, row.max_devices).run();
          if (!ins.meta.changes) return out(env, { ok: false, error: 'KEY này đã dùng đủ ' + row.max_devices + ' thiết bị cho phép. Liên hệ admin để đổi/reset thiết bị.' }, 403);
        }
        const used = (await env.DB.prepare('SELECT COUNT(*) c FROM devices WHERE key_id=?').bind(row.id).first()).c;
        const token = await sign(env, { k: row.id, d: dh, exp: exp || now + 365 * DAY });
        return out(env, { ok: true, token, permanent: !exp, expiresAt: exp, devicesUsed: used, maxDevices: row.max_devices });
      }
      if (p === '/api/verify' && req.method === 'POST') {
        const b = await body(req, 1500);
        if (await blocked(env, 'ver:' + ip, 120)) return out(env, { ok: false }, 429);
        await hit(env, 'ver:' + ip, 60000);
        const t = await unsign(env, b.token); if (!t || !DEVRE.test(String(b.deviceId || ''))) return out(env, { ok: false });
        if (!teq(t.d, await devHash(env, String(b.deviceId)))) return out(env, { ok: false });
        const r = await env.DB.prepare('SELECT k.revoked,k.expires_at FROM keys k JOIN devices d ON d.key_id=k.id AND d.device_hash=? WHERE k.id=?').bind(t.d, t.k).first();
        const okk = r && !r.revoked && (!r.expires_at || r.expires_at > Date.now());
        return out(env, { ok: !!okk, expiresAt: okk ? r.expires_at : null });
      }
      if (p === '/api/live' && req.method === 'GET') { // danh sách rương/túi — chỉ KEY hợp lệ mới xem được
        const m = /^Bearer (.+)$/.exec(req.headers.get('Authorization') || ''), dev = req.headers.get('X-Device-Id') || u.searchParams.get('dev') || '', t = m && await unsign(env, m[1]);
        if (!t || !DEVRE.test(dev) || !teq(String(t.d), await devHash(env, dev))) return out(env, { ok: false }, 401);
        const r = await env.DB.prepare('SELECT k.revoked,k.expires_at FROM keys k JOIN devices d ON d.key_id=k.id AND d.device_hash=? WHERE k.id=?').bind(t.d, t.k).first();
        if (!(r && !r.revoked && (!r.expires_at || r.expires_at > Date.now()))) return out(env, { ok: false }, 401);
        return out(env, { ok: true, now: Date.now(), items: await liveList(env) });
      }
      if (p === '/api/scan/ingest' && req.method === 'POST') { // app.py (GitHub Actions) đẩy kênh LIVE + rương/túi lên đây
        if (!env.INGEST_KEY) return out(env, { ok: false, error: 'Chưa đặt secret INGEST_KEY.' }, 503);
        if (!teq(req.headers.get('X-Ingest-Key') || '', String(env.INGEST_KEY))) return out(env, { ok: false }, 401);
        const b = await body(req, 600000);
        return out(env, await ingestRooms(env, Array.isArray(b.rooms) ? b.rooms : []));
      }
      // ---------- ADMIN ----------
      if (p === '/api/admin/login' && req.method === 'POST') {
        if (await blocked(env, 'adm:' + ip, 5)) return out(env, { ok: false, error: 'Thử sai quá nhiều. Đợi 15 phút.' }, 429);
        const b = await body(req, 600), hu = await hh(env, str(b.username, 80)), hp = await hh(env, str(b.password, 200));
        let hit_ = null;
        for (const a of ADMINS) { // so sánh hết mọi tài khoản, không thoát sớm
          const m = teq(hu, await hh(env, a.username)) & teq(hp, await hh(env, a.password));
          if (m) hit_ = a;
        }
        let ctvHit = null;
        if (!hit_) {
          await ensureCtv(env);
          const row = await env.DB.prepare('SELECT username,pw_hash FROM ctv WHERE username=?').bind(str(b.username, 80).trim().toLowerCase()).first();
          if (row && teq(row.pw_hash, await ctvPw(env, str(b.password, 200)))) ctvHit = row;
        }
        if (!hit_ && !ctvHit) { await hit(env, 'adm:' + ip, 900000); return out(env, { ok: false, error: 'Sai tên đăng nhập hoặc mật khẩu.' }, 401) }
        const exp = Date.now() + (b.remember ? 7 * DAY : 2 * 3600e3);
        if (ctvHit) return out(env, { ok: true, token: await sign(env, { adm: 1, c: 1, u: ctvHit.username, v: ctvHit.pw_hash.slice(0, 16), exp }), exp, role: 'ctv' });
        return out(env, { ok: true, token: await sign(env, { adm: 1, u: hit_.username, v: (await hh(env, 'pw:' + hit_.password)).slice(0, 16), exp }), exp, role: hit_.role === 'ctv' ? 'ctv' : 'admin' });
      }
      if (p.startsWith('/api/admin/')) {
        const role = await adminOK(env, req);
        if (!role) return out(env, { ok: false, error: 'Chưa đăng nhập.' }, 401);
        if (p === '/api/admin/me') return out(env, { ok: true, role, main: role === 'admin' && await isMain(env, req) });
        await ensureKeyOwner(env);
        const authMatch = /^Bearer (.+)$/.exec(req.headers.get('Authorization') || '');
        const authToken = authMatch ? await unsign(env, authMatch[1]) : null;
        // ----- QUẢN LÝ TÀI KHOẢN CTV (chỉ ADMIN) -----
        if (p === '/api/admin/ctv' || p.startsWith('/api/admin/ctv/')) {
          if (role !== 'admin' || !(await isMain(env, req))) return out(env, { ok: false, error: 'Chỉ admin chính mới quản lý được tài khoản CTV.' }, 403);
          await ensureCtv(env);
          if (p === '/api/admin/ctv' && req.method === 'GET') {
            const r = await env.DB.prepare('SELECT username,created_at,(SELECT COUNT(*) FROM keys WHERE owner_ctv=ctv.username) key_count FROM ctv ORDER BY created_at DESC LIMIT 200').all();
            return out(env, { ok: true, list: r.results });
          }
          if (p === '/api/admin/ctv' && req.method === 'POST') {
            const b = await body(req, 600), un = str(b.username, 40).trim().toLowerCase(), pw = str(b.password, 100);
            if (!CTVRE.test(un)) return out(env, { ok: false, error: 'Tên CTV 3-30 ký tự: a-z, 0-9, dấu . _ -' }, 400);
            if (pw.length < 6) return out(env, { ok: false, error: 'Mật khẩu tối thiểu 6 ký tự.' }, 400);
            if (ADMINS.some(a => String(a.username).toLowerCase() === un)) return out(env, { ok: false, error: 'Tên này trùng tài khoản admin.' }, 409);
            try { await env.DB.prepare('INSERT INTO ctv(username,pw_hash,created_at) VALUES(?,?,?)').bind(un, await ctvPw(env, pw), Date.now()).run() }
            catch { return out(env, { ok: false, error: 'Tên CTV đã tồn tại.' }, 409) }
            return out(env, { ok: true });
          }
          const dm = /^\/api\/admin\/ctv\/([A-Za-z0-9_.-]{3,30})$/.exec(p);
          if (dm && req.method === 'DELETE') {
            const un = dm[1].toLowerCase();
            await env.DB.batch([
              env.DB.prepare('DELETE FROM devices WHERE key_id IN (SELECT id FROM keys WHERE owner_ctv=?)').bind(un),
              env.DB.prepare('DELETE FROM keys WHERE owner_ctv=?').bind(un),
              env.DB.prepare('DELETE FROM ctv WHERE username=?').bind(un)
            ]);
            return out(env, { ok: true });
          }
          return out(env, { ok: false, error: 'Not found' }, 404);
        }
        // CTV chỉ xem key của mình, tạo key, thu hồi hoặc xóa key do chính mình tạo.
        const keyIdMatch = /^\/api\/admin\/keys\/(\d{1,12})$/.exec(p);
        if (role === 'ctv' && p.startsWith('/api/admin/keys') && !((p === '/api/admin/keys' && (req.method === 'GET' || req.method === 'POST')) || (keyIdMatch && req.method === 'PATCH'))) return out(env, { ok: false, error: 'CTV chỉ được tạo, thu hồi và xóa key của mình.' }, 403);
        // Tài khoản CTV chỉ quản lý KEY; sửa thông báo / danh sách CTV / cấu hình scan chỉ ADMIN
        if (role !== 'admin' && (p === '/api/admin/site' || p.startsWith('/api/admin/scan'))) return out(env, { ok: false, error: 'Chỉ admin mới có quyền này.' }, 403);
        // ----- SCAN RƯƠNG / TÚI (admin) -----
        if (p === '/api/admin/scan/settings' && req.method === 'GET') { const { S } = await getScan(env); return out(env, { ok: true, settings: publicScan(S) }) }
        if (p === '/api/admin/scan/settings' && req.method === 'PUT') {
          const b = await body(req, 40000), { S } = await getScan(env), N = { ...S };
          if (b.minCoins !== undefined) N.minCoins = int(b.minCoins, 0, 1e9, 0);
          if (b.minRatio !== undefined) N.minRatio = Math.min(1e6, Math.max(0, Number(b.minRatio) || 0));
          if (b.minViewers !== undefined) N.minViewers = int(b.minViewers, 0, 1e9, 0);
          if (b.types !== undefined) N.types = (Array.isArray(b.types) ? b.types : []).filter(x => x === 'ruong' || x === 'tui');
          if (b.levels !== undefined) N.levels = [...new Set((Array.isArray(b.levels) ? b.levels : String(b.levels).split(',')).map(x => String(x).trim()).filter(x => /^\d{1,2}$/.test(x)).map(Number))];
          if (b.batch !== undefined) N.batch = int(b.batch, 1, 18, 15);
          if (b.repoll !== undefined) N.repoll = int(b.repoll, 0, 8, 6);
          if (b.seeds !== undefined) N.seeds = parseSeeds(b.seeds);
          if (b.tgEnabled !== undefined) N.tgEnabled = !!b.tgEnabled;
          if (b.tgChat !== undefined) { const c = str(b.tgChat, 40).trim(); if (c && !TGCHAT.test(c)) return out(env, { ok: false, error: 'Chat ID không hợp lệ (số, vd -100123… hoặc @kenh).' }, 400); N.tgChat = c }
          if (b.tgToken !== undefined && String(b.tgToken).trim()) { const tk = String(b.tgToken).trim(); if (!TGTOK.test(tk)) return out(env, { ok: false, error: 'Token bot không hợp lệ.' }, 400); N.tgToken = tk }
          if (b.clearToken === true) N.tgToken = '';
          await putSetting(env, 'scan', N).run();
          return out(env, { ok: true, settings: publicScan(N) });
        }
        if (p === '/api/admin/scan/status' && req.method === 'GET') {
          const { S, state } = await getScan(env), ns = Math.floor(Date.now() / 1000), win = (Math.ceil(S.seeds.length / Math.max(1, S.batch)) + 1) * 60000 + 30000;
          const c = await env.DB.batch([env.DB.prepare('SELECT COUNT(*) c FROM scan_rooms WHERE is_live=1 AND last_seen>?').bind(Date.now() - win), env.DB.prepare('SELECT COUNT(*) c FROM scan_det WHERE detected_at>?').bind(ns - 86400), env.DB.prepare('SELECT id,kind,coins,winners,ratio,level,open_ts,detected_at,unique_id,notified FROM scan_det ORDER BY id DESC LIMIT 30')]);
          return out(env, { ok: true, enabled: true, seeds: S.seeds.length, cursor: state.cursor || 0, last: state.last || 0, lastScanned: state.scanned || 0, liveNow: c[0].results[0].c, found24h: c[1].results[0].c, recent: c[2].results, now: Date.now() });
        }
        if (p === '/api/admin/scan/logs' && req.method === 'GET') { const r = await env.DB.prepare('SELECT ts,level,msg FROM scan_logs ORDER BY id DESC LIMIT ?').bind(int(u.searchParams.get('limit'), 1, 300, 100)).all(); return out(env, { ok: true, logs: r.results }) }
        if (p === '/api/admin/scan/run' && req.method === 'POST') { if (await blocked(env, 'run:' + ip, 6)) return out(env, { ok: false, error: 'Bấm quá nhanh, đợi 1 phút.' }, 429); await hit(env, 'run:' + ip, 60000); return out(env, await scanTick(env, true)) }
        if (p === '/api/admin/scan/clear' && req.method === 'POST') { await env.DB.batch([env.DB.prepare('DELETE FROM scan_det'), env.DB.prepare('DELETE FROM scan_logs')]); return out(env, { ok: true }) }
        if (p === '/api/admin/scan/check' && req.method === 'POST') {
          const b = await body(req, 600), uname = normSeed(b.value);
          if (!uname) return out(env, { ok: false, error: 'Nhập username hoặc link TikTok.' }, 400);
          const rid = await ttRoomId(uname);
          if (!rid) return out(env, { ok: true, username: uname, live: false, message: 'Kênh này hiện KHÔNG phát LIVE (hoặc TikTok chặn truy vấn).' });
          const info = await ttRoomInfo(rid);
          if (!info) return out(env, { ok: true, username: uname, live: true, roomId: rid, message: 'Đang LIVE nhưng không đọc được thông tin phòng.' });
          const sm = roomSummary(info, uname), pr = parsePrizes(info);
          return out(env, { ok: true, username: uname, live: true, roomId: rid, title: sm.title, viewers: sm.viewers, prizes: pr, message: 'Đang LIVE' + (pr.length ? ' — có ' + pr.length + ' rương/túi' : ' — chưa có rương/túi') });
        }
        if (p === '/api/admin/scan/test-telegram' && req.method === 'POST') {
          const b = await body(req, 800), { S } = await getScan(env), tk = String(b.token || '').trim() || S.tgToken, ch = String(b.chat || '').trim() || S.tgChat;
          if (!TGTOK.test(tk || '') || !TGCHAT.test(ch || '')) return out(env, { ok: false, error: 'Thiếu hoặc sai token / chat id.' }, 400);
          const r = await tgSend(tk, ch, '✅ PDuy — kết nối Telegram thành công!\nThông báo rương/túi sẽ tự động gửi về đây.');
          return out(env, { ok: r.ok, error: r.ok ? '' : (r.error || 'Telegram từ chối.') });
        }
        const rd = /^\/api\/admin\/keys\/(\d{1,12})\/reset-devices$/.exec(p);
        if (rd && req.method === 'POST') { await env.DB.prepare('DELETE FROM devices WHERE key_id=?').bind(+rd[1]).run(); return out(env, { ok: true }) }
        if (p === '/api/admin/keys' && req.method === 'GET') {
          await purge(env);
          const r = role === 'ctv'
            ? await env.DB.prepare('SELECT id,key_hint,label,duration_days,max_devices,created_at,activated_at,expires_at,revoked,(SELECT COUNT(*) FROM devices d WHERE d.key_id=keys.id) devs FROM keys WHERE owner_ctv=? ORDER BY id DESC LIMIT 500').bind(authToken.u).all()
            : await env.DB.prepare('SELECT id,key_hint,label,duration_days,max_devices,created_at,activated_at,expires_at,revoked,(SELECT COUNT(*) FROM devices d WHERE d.key_id=keys.id) devs FROM keys ORDER BY id DESC LIMIT 500').all();
          return out(env, { ok: true, keys: r.results });
        }
        if (p === '/api/admin/keys' && req.method === 'POST') {
          const b = await body(req), days = int(b.durationDays, 0, 3650, 30), md = int(b.maxDevices, 1, 20, 1), label = str(b.label, 40), now = Date.now();
          const custom = normKey(b.custom), list = [];
          if (b.custom && !KEYRE.test(custom)) return out(env, { ok: false, error: 'Key tùy chọn chỉ gồm A-Z, 0-9, dấu - (8-40 ký tự).' }, 400);
          const n = custom ? 1 : int(b.count, 1, 50, 1);
          for (let i = 0; i < n; i++) {
            const k = custom || genKey();
            try { await env.DB.prepare('INSERT INTO keys(key_hash,key_hint,label,duration_days,max_devices,created_at,owner_ctv) VALUES(?,?,?,?,?,?,?)').bind(await keyHash(env, k), k.slice(-4), label, days, md, now, role === 'ctv' ? authToken.u : null).run(); list.push(k) }
            catch { if (custom) return out(env, { ok: false, error: 'Key này đã tồn tại.' }, 409); i-- }
          }
          return out(env, { ok: true, keys: list }); // key gốc chỉ hiện đúng 1 lần này
        }
        const m = /^\/api\/admin\/keys\/(\d{1,12})$/.exec(p);
        if (m && req.method === 'PATCH') {
          const id = +m[1], b = await body(req, 600), r = await env.DB.prepare('SELECT * FROM keys WHERE id=?').bind(id).first();
          if (!r || (role === 'ctv' && r.owner_ctv !== authToken.u)) return out(env, { ok: false, error: 'Không tìm thấy key hoặc bạn không có quyền.' }, 404);
          if (role === 'ctv') {
            if (Object.keys(b).length !== 1 || b.revoked === undefined) return out(env, { ok: false, error: 'CTV chỉ được thu hồi hoặc khôi phục key.' }, 403);
            await env.DB.prepare('UPDATE keys SET revoked=? WHERE id=? AND owner_ctv=?').bind(b.revoked ? 1 : 0, id, authToken.u).run();
            return out(env, { ok: true });
          }
          let { duration_days: dd, expires_at: ex, max_devices: md, revoked: rv, label: lb } = r;
          if (b.permanent === true) { dd = 0; ex = null }
          if (b.durationDays !== undefined) { dd = int(b.durationDays, 0, 3650, dd); if (r.activated_at) ex = dd > 0 ? r.activated_at + dd * DAY : null }
          if (b.addDays !== undefined) { const a = int(b.addDays, -3650, 3650, 0); if (r.activated_at) { if (ex) ex += a * DAY } else dd = Math.max(1, dd + a) }
          if (b.maxDevices !== undefined) md = int(b.maxDevices, 1, 20, md);
          if (b.revoked !== undefined) rv = b.revoked ? 1 : 0;
          if (b.label !== undefined) lb = str(b.label, 40);
          await env.DB.prepare('UPDATE keys SET duration_days=?,expires_at=?,max_devices=?,revoked=?,label=? WHERE id=?').bind(dd, ex, md, rv, lb, id).run();
          return out(env, { ok: true });
        }
        if (m && req.method === 'DELETE') {
          if (role === 'ctv') return out(env, { ok: false, error: 'CTV không có quyền xóa key; hãy dùng chức năng thu hồi.' }, 403);
          const owned = await env.DB.prepare('SELECT owner_ctv FROM keys WHERE id=?').bind(+m[1]).first();
          if (!owned || (role === 'ctv' && owned.owner_ctv !== authToken.u)) return out(env, { ok: false, error: 'Không tìm thấy key hoặc bạn không có quyền.' }, 404);
          await env.DB.batch([env.DB.prepare('DELETE FROM devices WHERE key_id=?').bind(+m[1]), env.DB.prepare('DELETE FROM keys WHERE id=?').bind(+m[1])]);
          return out(env, { ok: true });
        }
        if (p === '/api/admin/site' && req.method === 'PUT') {
          const b = await body(req, 20000), n = b.notice || {};
          const site = {
            notice: { enabled: n.enabled !== false, title: str(n.title, 60), welcome: str(n.welcome, 200),
              sections: (Array.isArray(n.sections) ? n.sections : []).slice(0, 10).map(s => ({ h: str(s && s.h, 80), p: str(s && s.p, 600) })),
              contactLabel: str(n.contactLabel, 60), contactUrl: url(n.contactUrl) },
            ctv: (Array.isArray(b.ctv) ? b.ctv : []).slice(0, 50).map(c => ({ name: str(c && c.name, 40), note: str(c && c.note, 80), contact: url(c && c.contact) })),
            ctvApplyUrl: url(b.ctvApplyUrl)
          };
          await env.DB.prepare('INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').bind('site', JSON.stringify(site)).run();
          return out(env, { ok: true });
        }
      }
      return out(env, { ok: false, error: 'Not found' }, 404);
    } catch (e) { return out(env, { ok: false, error: 'Yêu cầu không hợp lệ.' }, 400) }
  }
};
