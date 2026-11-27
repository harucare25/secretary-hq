/* 서현 비서실 — 단일 페이지 대시보드
 * 제로-지식: AES-GCM 데이터 + RSA-OAEP 키 잠금, 개인키는 사용자 비밀번호(PBKDF2)로만 풀림.
 * 저장: 월별 샤드(data/YYYY-MM.enc.json) + manifest + 메모 샤드, GitHub API 커밋.
 */
'use strict';

const CONFIG = {
  owner: 'harucare25',
  repo: 'secretary-hq',
  branch: 'main',
  manifest: 'data/manifest.json',
  keystore: 'data/keystore.json',
  pubkey: 'data/public_key.jwk'
};
const ITER = 600000;
const LS = { pat: 'hq.pat', keystore: 'hq.keystore', xai: 'hq.xai', xaiModel: 'hq.xaiModel' };

const CATS = [
  { k: 'strategy', no: '01', name: '브랜드 전략·R&D', c: '#c08a4e' },
  { k: 'ops',      no: '02', name: '공구·물류·재무', c: '#a9713f' },
  { k: 'content',  no: '03', name: '콘텐츠·마케팅', c: '#8f6b4a' },
  { k: 'science',  no: '04', name: '원료·심의·CS',  c: '#6f7c46' },
  { k: 'growth',   no: '05', name: '셀러·제휴·조직', c: '#9a7b3f' },
  { k: 'family',   no: '06', name: '가족·교육·주거', c: '#b06a5a' },
  { k: 'care',     no: '07', name: '케어·안목·취향', c: '#b18a6a' },
  { k: 'daily',    no: '08', name: '일상·팩트·자동화', c: '#6f7d86' }
];
const CATMAP = Object.fromEntries(CATS.map(c => [c.k, c]));
const ST = { pending: '미실행', done: '실행함', discarded: '버림' };
const AGENTS = [
  { n: '오니', e: '🟡' }, { n: '그록봇', e: '🟠' }, { n: '부이', e: '🔵' }, { n: '서현님', e: '👑' }
];
const AGMAP = Object.fromEntries(AGENTS.map(a => [a.n, a]));

const S = {
  unlocked: false, mode: null, pass: null, priv: null, pub: null, keystore: null,
  manifest: null, months: new Map(), memos: [], memoEnv: null, memoSalt: null,
  pat: null, filter: { status: 'pending', cat: 'all', q: '', source: 'all', month: null },
  memoFilter: 'all', memoAuthor: '서현님', memoMode: 'memo', loading: new Set(), bootError: null,
  xai: null, xaiModel: 'grok-3-mini',
  sync: 'locked', queue: Promise.resolve(), timers: {}, lastAction: null
};

/* ── 유틸 ───────────────────────────────────── */
const $ = s => document.querySelector(s);
const $$ = s => Array.from(document.querySelectorAll(s));
const te = new TextEncoder(), td = new TextDecoder();
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function b64(buf) {
  const b = new Uint8Array(buf); let s = ''; const C = 0x8000;
  for (let i = 0; i < b.length; i += C) s += String.fromCharCode.apply(null, b.subarray(i, i + C));
  return btoa(s);
}
function ub64(str) {
  const bin = atob(str); const u = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
  return u;
}
const rand = n => crypto.getRandomValues(new Uint8Array(n));
const nowISO = () => new Date().toISOString();
const uid = p => (p || 'x') + '-' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
const monthOf = d => (d || '').slice(0, 7);
function stamp() {
  const d = new Date();
  const p = n => String(n).padStart(2, '0');
  return `${p(d.getMonth() + 1)}.${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}
function dayLabel(d) { return d ? d.slice(5).replace('-', '.') : ''; }
function cmpDesc(a, b) { return a.date === b.date ? (a.id < b.id ? 1 : -1) : (a.date < b.date ? 1 : -1); }
function lsGet(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }
function lsSet(k, v) { try { localStorage.setItem(k, v); } catch (e) {} }
function lsDel(k) { try { localStorage.removeItem(k); } catch (e) {} }

/* ── 암호 ───────────────────────────────────── */
async function deriveKek(pass, salt, iter) {
  const base = await crypto.subtle.importKey('raw', te.encode(pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: iter || ITER, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function aesEnc(key, text) {
  const iv = rand(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, te.encode(text));
  return { iv: b64(iv), box: b64(ct) };
}
async function aesDec(key, iv, box) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: ub64(iv) }, key, ub64(box));
  return td.decode(pt);
}
async function sealPassword(payload, pass, saltB64, kind, month) {
  const salt = saltB64 ? ub64(saltB64) : rand(16);
  const kek = await deriveKek(pass, salt);
  const { iv, box } = await aesEnc(kek, JSON.stringify(payload));
  return {
    format: 'secretary-hq-shard', version: 1, stage: 'bootstrap', kind: kind || 'month',
    month: month || null,
    kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations: ITER, salt: b64(salt) },
    iv, box, updatedAt: nowISO()
  };
}
async function openPassword(pass, env) {
  const kek = await deriveKek(pass, ub64(env.kdf.salt), env.kdf.iterations || ITER);
  return JSON.parse(await aesDec(kek, env.iv, env.box));
}
async function sealRsa(payload, pub, kind, month) {
  const dek = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const raw = await crypto.subtle.exportKey('raw', dek);
  const iv = rand(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, dek, te.encode(JSON.stringify(payload)));
  const wrapped = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, pub, raw);
  return {
    format: 'secretary-hq-shard', version: 2, stage: 'ready', kind: kind || 'month',
    month: month || null, alg: { kem: 'RSA-OAEP-SHA-256', dek: 'AES-GCM-256' },
    wrappedKey: b64(wrapped), iv: b64(iv), box: b64(ct), updatedAt: nowISO()
  };
}
async function openRsa(env, priv) {
  const raw = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, priv, ub64(env.wrappedKey));
  const dek = await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['decrypt']);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: ub64(env.iv) }, dek, ub64(env.box));
  return JSON.parse(td.decode(pt));
}
async function makeKeystore(pass) {
  const kp = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true, ['encrypt', 'decrypt']);
  const publicJwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
  const privJwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
  const salt = rand(16);
  const kek = await deriveKek(pass, salt);
  const { iv, box } = await aesEnc(kek, JSON.stringify(privJwk));
  return {
    kp,
    keystore: {
      format: 'secretary-hq-keystore', version: 1, publicJwk,
      kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations: ITER, salt: b64(salt) },
      cipher: { name: 'AES-GCM', iv }, wrappedPrivateKey: box, createdAt: nowISO()
    }
  };
}
async function openKeystore(pass, ks) {
  const kek = await deriveKek(pass, ub64(ks.kdf.salt), ks.kdf.iterations || ITER);
  const jwk = JSON.parse(await aesDec(kek, ks.cipher.iv, ks.wrappedPrivateKey));
  return crypto.subtle.importKey('jwk', jwk, { name: 'RSA-OAEP', hash: 'SHA-256' }, true, ['decrypt']);
}
async function importPub(jwk) {
  return crypto.subtle.importKey('jwk', jwk, { name: 'RSA-OAEP', hash: 'SHA-256' }, true, ['encrypt']);
}

/* ── GitHub ─────────────────────────────────── */
function ghHeaders(extra) {
  return Object.assign({
    'Accept': 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28'
  }, S.pat ? { Authorization: 'Bearer ' + S.pat } : {}, extra || {});
}
async function ghGet(path) {
  const url = `https://api.github.com/repos/${CONFIG.owner}/${CONFIG.repo}/contents/${path}?ref=${CONFIG.branch}&t=${Date.now()}`;
  const r = await fetch(url, { headers: ghHeaders(), cache: 'no-store' });
  if (r.status === 404) return null;
  if (!r.ok) throw new Error('GitHub 읽기 실패 (' + r.status + ')');
  return r.json();
}
async function ghPut(path, obj, msg, sha) {
  const body = { message: msg, content: b64(te.encode(JSON.stringify(obj, null, 1))), branch: CONFIG.branch };
  if (sha) body.sha = sha;
  const r = await fetch(`https://api.github.com/repos/${CONFIG.owner}/${CONFIG.repo}/contents/${path}`, {
    method: 'PUT', headers: ghHeaders({ 'Content-Type': 'application/json' }), body: JSON.stringify(body)
  });
  if (!r.ok) { const t = await r.text(); throw new Error('GitHub 저장 실패 (' + r.status + ') ' + t.slice(0, 100)); }
  return r.json();
}
/* 최신 sha를 먼저 조회한 뒤 커밋 — 동시 수정 충돌 완화(최대 3회 재시도) */
async function ghPutSafe(path, obj, msg) {
  let lastErr;
  for (let i = 0; i < 3; i++) {
    try {
      const cur = await ghGet(path);
      return await ghPut(path, obj, msg, cur && cur.sha);
    } catch (e) {
      lastErr = e;
      if (!/\((409|422)\)/.test(e.message) && i > 0) throw e;
      await new Promise(r => setTimeout(r, 350 + i * 350));
    }
  }
  throw lastErr;
}
async function fetchJSON(url) {
  const r = await fetch(url + (url.includes('?') ? '&' : '?') + 't=' + Date.now(), { cache: 'no-store' });
  if (r.status === 404) return null;
  if (!r.ok) throw new Error('불러오기 실패 (' + r.status + ')');
  return r.json();
}
function queue(fn) {
  const p = S.queue.then(fn, fn);
  S.queue = p.catch(() => {});
  return p;
}

/* ── 상태 배지 ──────────────────────────────── */
function setSync(state, msg) {
  S.sync = state;
  const el = $('#sync-badge'), t = $('#sync-text');
  if (!el) return;
  el.className = 'badge ' + ({
    locked: 'locked', saved: '', dirty: 'saving', saving: 'saving', local: 'local', error: 'error'
  }[state] || 'locked');
  t.textContent = msg || ({
    locked: '잠김', saved: '실시간 연결', dirty: '저장 대기', saving: '저장 중',
    local: '로컬 저장', error: '저장 오류'
  }[state] || '잠김');
}

/* ── 토스트 ─────────────────────────────────── */
let toastTimer = null;
function toast(msg, actionLabel, actionFn) {
  const el = $('#toast');
  el.innerHTML = '<span>' + esc(msg) + '</span>' + (actionLabel ? ' <button class="toast-act">' + esc(actionLabel) + '</button>' : '');
  el.classList.remove('hidden');
  const b = el.querySelector('.toast-act');
  if (b) b.onclick = () => { el.classList.add('hidden'); if (actionFn) actionFn(); };
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), 7000);
}

/* ── 로컬 암호문 캐시 (PAT 없이도 새로고침 후 유지) ── */
function cacheKey(month) { return 'hq.cache.' + (month || 'memo'); }
async function preferCache(rec, month) {
  const raw = lsGet(cacheKey(month));
  if (!raw || !rec) return rec;
  try {
    const cached = JSON.parse(raw);
    if (!cached) return rec;
    if (rec.env && rec.env.updatedAt && cached.updatedAt && cached.updatedAt <= rec.env.updatedAt) return rec;
    const p = await openShard(cached);
    if (p && Array.isArray(p.items)) { rec.items = p.items; rec.env = cached; S.localUsed = true; }
  } catch (e) {}
  return rec;
}

/* ── 데이터 로드 ────────────────────────────── */
function manifestMonth(month) {
  return (S.manifest.months || []).find(m => m.month === month);
}
function baseFile(month) {
  const m = manifestMonth(month);
  return m && m.parts && m.parts[0] ? m.parts[0].file : `data/${month}.enc.json`;
}
function countStatuses(items) {
  const c = { pending: 0, done: 0, discarded: 0 };
  items.forEach(i => { c[i.status] = (c[i.status] || 0) + 1; });
  return c;
}
async function openShard(env) {
  if (!env) return null;
  if (env.stage === 'bootstrap') return openPassword(S.pass, env);
  return openRsa(env, S.priv);
}
async function ensureMonth(month) {
  if (!month || S.months.has(month)) return S.months.get(month);
  const m = manifestMonth(month);
  if (!m) return null;
  S.loading.add(month); renderStatus();
  const items = [];
  for (const part of (m.parts || [])) {
    try {
      const env = await fetchJSON(part.file);
      if (!env) continue;
      const payload = await openShard(env);
      (payload.items || []).forEach(it => { if (!items.some(x => x.id === it.id)) items.push(it); });
      if (part === m.parts[0]) S.months.set(month, { items, env, salt: env.kdf && env.kdf.salt });
    } catch (e) { console.warn('part fail', part.file, e); }
  }
  if (!S.months.has(month)) S.months.set(month, { items, env: null, salt: null });
  else S.months.get(month).items = items;
  await preferCache(S.months.get(month), month);
  S.loading.delete(month);
  render();
  return S.months.get(month);
}
async function loadAllMonths() {
  for (const m of (S.manifest.months || [])) await ensureMonth(m.month);
  render();
}
async function loadMemo() {
  const idx = S.manifest.memo;
  if (!idx || !idx.parts || !idx.parts.length) { S.memos = []; return; }
  const out = [];
  for (const part of idx.parts) {
    try {
      const env = await fetchJSON(part.file);
      if (!env) continue;
      const payload = await openShard(env);
      (payload.messages || []).forEach(m => { if (!out.some(x => x.id === m.id)) out.push(m); });
      if (part === idx.parts[0]) { S.memoEnv = env; S.memoSalt = env.kdf && env.kdf.salt; }
    } catch (e) { console.warn('memo fail', e); }
  }
  out.sort((a, b) => (a.at < b.at ? 1 : -1));
  S.memos = out;
  const raw = lsGet(cacheKey('memo'));
  if (raw) {
    try {
      const cached = JSON.parse(raw);
      if (cached && (!S.memoEnv || !S.memoEnv.updatedAt || !cached.updatedAt || cached.updatedAt > S.memoEnv.updatedAt)) {
        const p = await openShard(cached);
        if (p && Array.isArray(p.messages)) { S.memos = p.messages; S.memoEnv = cached; S.localUsed = true; }
      }
    } catch (e) {}
  }
}

/* ── 저장 ───────────────────────────────────── */
function scheduleMonthSave(month, reason) {
  clearTimeout(S.timers[month]);
  setSync(S.pat ? 'dirty' : 'local');
  S.timers[month] = setTimeout(() => { saveMonth(month, reason); }, 600);
}
async function saveMonth(month, reason) {
  const rec = S.months.get(month);
  if (!rec || !S.unlocked) return;
  const items = rec.items.slice().sort(cmpDesc);
  const payload = { schema: 'secretary-hq/month', month, items };
  let env;
  try {
    env = S.mode === 'ready'
      ? await sealRsa(payload, S.pub, 'month', month)
      : await sealPassword(payload, S.pass, rec.salt, 'month', month);
  } catch (e) { setSync('error'); toast('암호화 실패: ' + e.message); return; }
  rec.env = env;
  const m = manifestMonth(month);
  if (m) {
    m.parts = m.parts || [{ file: baseFile(month), count: 0 }];
    m.parts[0].count = items.length;
    m.parts[0].updatedAt = env.updatedAt;
    m.counts = countStatuses(items);
  }
  if (!S.pat) { lsSet(cacheKey(month), JSON.stringify(env)); setSync('local'); renderCounts(); return; }
  try {
    setSync('saving');
    await queue(() => ghPutSafe(baseFile(month), env, `hq: ${month} ${reason} · ${stamp()}`));
    await queue(() => ghPutSafe(CONFIG.manifest, S.manifest, `hq: manifest · ${stamp()}`));
    setSync('saved');
    renderCounts();
  } catch (e) {
    setSync('error');
    toast('저장 실패 — ' + e.message);
  }
}
async function saveMemo(reason) {
  if (!S.unlocked) return;
  const payload = { schema: 'secretary-hq/memo', messages: S.memos };
  let env;
  try {
    env = S.mode === 'ready'
      ? await sealRsa(payload, S.pub, 'memo', null)
      : await sealPassword(payload, S.pass, S.memoSalt, 'memo', null);
  } catch (e) { setSync('error'); toast('메모 암호화 실패: ' + e.message); return; }
  S.memoEnv = env;
  if (S.manifest.memo) {
    S.manifest.memo.parts = S.manifest.memo.parts && S.manifest.memo.parts.length
      ? S.manifest.memo.parts : [{ file: 'data/memo.enc.json', count: 0 }];
    S.manifest.memo.parts[0].count = S.memos.length;
    S.manifest.memo.parts[0].updatedAt = env.updatedAt;
  }
  if (!S.pat) { lsSet(cacheKey(null), JSON.stringify(env)); setSync('local'); return; }
  try {
    setSync('saving');
    const file = (S.manifest.memo.parts && S.manifest.memo.parts[0].file) || 'data/memo.enc.json';
    await queue(() => ghPutSafe(file, env, `hq: memo ${reason} · ${stamp()}`));
    await queue(() => ghPutSafe(CONFIG.manifest, S.manifest, `hq: manifest · ${stamp()}`));
    setSync('saved');
  } catch (e) { setSync('error'); toast('메모 저장 실패 — ' + e.message); }
}

/* ── 렌더 ───────────────────────────────────── */
function allLoadedItems() {
  const out = [];
  S.months.forEach(rec => out.push.apply(out, rec.items));
  return out;
}
function visibleItems() {
  const f = S.filter;
  let items;
  if (f.month === 'all') items = allLoadedItems();
  else if (f.month && S.months.has(f.month)) items = S.months.get(f.month).items;
  else items = allLoadedItems();
  const q = f.q.trim().toLowerCase();
  return items.filter(i => {
    if (f.status !== 'all' && i.status !== f.status) return false;
    if (f.cat !== 'all' && i.category !== f.cat) return false;
    if (f.source !== 'all' && i.source_ai !== f.source) return false;
    if (q) {
      const hay = (i.title + ' ' + i.summary + ' ' + (i.action || '') + ' ' + i.date + ' ' +
        (CATMAP[i.category] ? CATMAP[i.category].name : '') + ' ' + i.source_ai).toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  }).sort(cmpDesc);
}
function renderAgents() {
  $('#agents').innerHTML = AGENTS.slice(0, 3).map(a =>
    `<span class="agent"><b>${a.e}</b>${esc(a.n)}</span>`).join('');
}
function renderCounts() {
  const f = S.filter;
  const c = { pending: 0, done: 0, discarded: 0 };
  if (f.month && f.month !== 'all' && manifestMonth(f.month)) {
    const mc = manifestMonth(f.month).counts || {};
    c.pending = mc.pending || 0; c.done = mc.done || 0; c.discarded = mc.discarded || 0;
  } else {
    (S.manifest.months || []).forEach(m => {
      const mc = m.counts || {};
      c.pending += mc.pending || 0; c.done += mc.done || 0; c.discarded += mc.discarded || 0;
    });
  }
  const sel = f.status;
  $('#counts').innerHTML =
    `<button class="cnt ${sel === 'pending' ? 'on' : ''}" data-cnt="pending">미실행<b>${c.pending}</b></button>` +
    `<button class="cnt ${sel === 'done' ? 'on' : ''}" data-cnt="done">실행함<b>${c.done}</b></button>` +
    `<button class="cnt ${sel === 'discarded' ? 'on' : ''}" data-cnt="discarded">버림<b>${c.discarded}</b></button>`;
  $$('#counts .cnt').forEach(b => b.onclick = () => setFilter({ status: b.dataset.cnt }));
}
function renderMonthSelect() {
  const sel = $('#f-month');
  const months = (S.manifest.months || []).map(m => m.month);
  const cur = S.filter.month;
  sel.innerHTML = months.map(m => {
    const [y, mm] = m.split('-');
    return `<option value="${m}">${y.slice(2)}년 ${Number(mm)}월</option>`;
  }).join('') + '<option value="all">전체 기간 (모든 달)</option>';
  sel.value = (cur === 'all' || months.includes(cur)) ? cur : (months[0] || 'all');
}
function renderChips() {
  const f = S.filter;
  const counts = {};
  const items = f.month === 'all' ? allLoadedItems() : (S.months.get(f.month) ? S.months.get(f.month).items : allLoadedItems());
  items.forEach(i => {
    if (f.status !== 'all' && i.status !== f.status) return;
    if (f.source !== 'all' && i.source_ai !== f.source) return;
    counts[i.category] = (counts[i.category] || 0) + 1;
  });
  $('#cat-chips').innerHTML =
    `<button class="chip ${f.cat === 'all' ? 'active' : ''}" data-cat="all">전체</button>` +
    CATS.map(c => `<button class="chip ${f.cat === c.k ? 'active' : ''}" data-cat="${c.k}">
      <i class="dt" style="background:${c.c}"></i>${esc(c.name)}<span class="ct">${counts[c.k] || 0}</span></button>`).join('');
  $$('#cat-chips .chip').forEach(b => b.onclick = () => setFilter({ cat: b.dataset.cat }));
}
function renderStatus() {
  $$('#status-seg .seg-btn').forEach(b => b.classList.toggle('active', b.dataset.status === S.filter.status));
  const ld = S.loading.size ? `<p class="loading">불러오는 중…</p>` : '';
  let el = $('#loading-note');
  if (!el) { el = document.createElement('p'); el.id = 'loading-note'; }
  el.className = 'loading' + (S.loading.size ? '' : ' hidden');
  el.textContent = '불러오는 중…';
  const anchor = $('#list');
  if (el.parentNode !== anchor.parentNode) anchor.parentNode.insertBefore(el, anchor);
}
function renderList() {
  const items = visibleItems();
  const list = $('#list');
  list.innerHTML = items.map(i => {
    const cat = CATMAP[i.category] || { name: i.category, c: '#999' };
    return `<article class="card item ${i.status}" data-id="${esc(i.id)}">
      <div class="top">
        <span class="tag"><i class="dt" style="background:${cat.c}"></i>${esc(cat.name)}</span>
        <span class="meta">${esc(dayLabel(i.date))} · ${esc(i.source_ai)}</span>
      </div>
      <h3>${esc(i.title)}</h3>
      <p class="sum">${esc(i.summary)}</p>
      ${i.action ? `<p class="act"><span class="arw">→</span><span>${esc(i.action)}</span></p>` : ''}
      <div class="foot">
        <button class="st ${i.status === 'done' ? 'on-done' : ''}" data-act="done">실행함</button>
        <button class="st ${i.status === 'pending' ? 'on-pending' : ''}" data-act="pending">미실행</button>
        <button class="st ${i.status === 'discarded' ? 'on-discarded' : ''}" data-act="discarded">버림</button>
      </div>
    </article>`;
  }).join('');
  $('#list-empty').classList.toggle('hidden', items.length > 0);

  // 다른 달에 있을 수 있음 안내
  const oldHint = $('#old-hint');
  if (oldHint) oldHint.remove();
  const unloaded = (S.manifest.months || []).filter(m => !S.months.has(m.month));
  if (items.length === 0 && S.filter.q.trim() && unloaded.length) {
    const p = document.createElement('button');
    p.id = 'old-hint'; p.className = 'old-hint';
    p.textContent = `이전 달(${unloaded.map(m => Number(m.month.split('-')[1]) + '월').join(', ')})에서도 검색`;
    p.onclick = () => { setFilter({ month: 'all' }); loadAllMonths(); };
    $('#list-empty').after(p);
  }
  $$('#list .item').forEach(card => {
    const id = card.dataset.id;
    card.querySelectorAll('.st').forEach(b => {
      b.onclick = ev => { ev.stopPropagation(); setStatus(id, b.dataset.act); };
    });
    card.querySelector('h3').onclick = () => card.classList.toggle('open');
    card.querySelector('.sum').onclick = () => card.classList.toggle('open');
  });
}
function renderMemo() {
  const isMemo = S.memoMode === 'memo';
  $$('#memo-mode .mode').forEach(b => b.classList.toggle('active', b.dataset.mode === S.memoMode));
  $('#memo-authors').classList.toggle('hidden', !isMemo);
  $('#memo-tagbtns').classList.toggle('hidden', !isMemo);
  $('#memo-cat').classList.toggle('hidden', isMemo);
  if (!isMemo && !$('#memo-cat').dataset.ready) {
    $('#memo-cat').innerHTML = CATS.map(c => `<option value="${c.k}">${esc(c.name)}</option>`).join('');
    $('#memo-cat').dataset.ready = '1';
  }
  if (!isMemo && S.filter.cat !== 'all') $('#memo-cat').value = S.filter.cat;

  $('#memo-authors').innerHTML = AGENTS.map(a =>
    `<button class="au ${S.memoAuthor === a.n ? 'active' : ''}" data-au="${a.n}">${a.e} ${esc(a.n)}</button>`).join('');
  $$('#memo-authors .au').forEach(b => b.onclick = () => { S.memoAuthor = b.dataset.au; renderMemo(); });

  const tags = ['@오니', '@그록봇', '@부이', '@all'];
  $('#memo-tagbtns').innerHTML = tags.map(t => `<button class="tb" data-tag="${t}">${t}</button>`).join('');
  $$('#memo-tagbtns .tb').forEach(b => b.onclick = () => {
    const ta = $('#memo-text');
    ta.value = (ta.value ? ta.value.replace(/\s+$/, '') + ' ' : '') + b.dataset.tag + ' ';
    ta.focus();
  });

  const ta = $('#memo-text'), btn = $('#memo-send'), hint = $('#memo-hint');
  if (S.memoMode === 'grok') {
    ta.placeholder = '예: 멀티16 2차 공구 마감 후 정산에서 놓치기 쉬운 항목 3가지만 짚어줘';
    btn.textContent = '그록에게 묻기';
    hint.textContent = S.xai ? '답변은 작업실에 🟠 그록 카드로 들어옵니다.' : '먼저 설정에서 xAI API 키를 넣어 주세요.';
  } else if (S.memoMode === 'vooy') {
    ta.placeholder = '부이에서 복사한 답변을 그대로 붙여넣으세요';
    btn.textContent = '카드로 만들기';
    hint.textContent = '첫 줄을 제목, 전체를 요약으로 카드화합니다.';
  } else {
    ta.placeholder = '예: @오니 내일 아침 브리핑에 공구 마감 수치 넣어줘';
    btn.textContent = '남기기';
    hint.textContent = '';
  }

  const filters = [{ k: 'all', n: '전체' }, { k: '@오니', n: '@오니' }, { k: '@그록봇', n: '@그록봇' },
    { k: '@부이', n: '@부이' }, { k: '@all', n: '@all' }, { k: 'me', n: '내가 쓴' }];
  $('#memo-chips').innerHTML = filters.map(f =>
    `<button class="chip ${S.memoFilter === f.k ? 'active' : ''}" data-mf="${f.k}">${esc(f.n)}</button>`).join('');
  $$('#memo-chips .chip').forEach(b => b.onclick = () => { S.memoFilter = b.dataset.mf; renderMemo(); });

  const list = S.memos.filter(m => {
    if (S.memoFilter === 'all') return true;
    if (S.memoFilter === 'me') return m.from === '서현님';
    return (m.tags || []).includes(S.memoFilter);
  });
  $('#memo-list').innerHTML = list.map(m => {
    const a = AGMAP[m.from] || { e: '💬' };
    return `<div class="msg ${m.from === '서현님' ? 'me' : ''}">
      <div class="av">${a.e}</div>
      <div class="body">
        <div class="who">${esc(m.from)}<span>${esc(m.atLabel || '')}</span></div>
        <div class="bubble">${esc(m.text)}</div>
        ${(m.tags || []).length ? `<div class="tagline">${m.tags.map(t => `<span class="mini-tag">${esc(t)}</span>`).join('')}</div>` : ''}
      </div>
    </div>`;
  }).join('');
  $('#memo-empty').classList.toggle('hidden', list.length > 0);
}
function render() {
  renderCounts(); renderMonthSelect(); renderChips(); renderStatus(); renderList(); renderMemo();
  [...$('#status-seg').children].forEach(b => b.classList.toggle('active', b.dataset.status === S.filter.status));
}
function setFilter(patch) {
  Object.assign(S.filter, patch);
  if (patch.month && patch.month !== 'all' && !S.months.has(patch.month)) ensureMonth(patch.month);
  if (patch.month === 'all') loadAllMonths();
  render();
}

/* ── 동작 ───────────────────────────────────── */
function findItem(id) {
  for (const rec of S.months.values()) {
    const it = rec.items.find(x => x.id === id);
    if (it) return it;
  }
  return null;
}
function openAdd() {
  $('#a-cat').innerHTML = CATS.map(c => `<option value="${c.k}">${esc(c.name)}</option>`).join('');
  if (S.filter.cat !== 'all') $('#a-cat').value = S.filter.cat;
  $('#a-date').value = new Date().toISOString().slice(0, 10);
  openSheet('#add');
}
function setStatus(id, next) {
  const it = findItem(id);
  if (!it) return;
  const prev = it.status;
  if (prev === next) return;
  it.status = next;
  const month = monthOf(it.date);
  const li = $('#list').querySelector(`[data-id="${id}"]`);
  if (li && S.filter.status !== 'all' && S.filter.status !== next) {
    li.classList.add('leaving');
    setTimeout(() => renderList(), 160);
  } else {
    renderList();
  }
  toast(ST[next] + '으로 옮겼어요', '되돌리기', () => {
    it.status = prev; renderList(); scheduleMonthSave(month, '상태 되돌림');
  });
  renderChips(); renderCounts();
  if (manifestMonth(month)) {
    const m = manifestMonth(month);
    const c = countStatuses(S.months.get(month).items);
    m.counts = c;
  }
  scheduleMonthSave(month, '상태 ' + ST[next]);
}
function addItem(e) {
  e.preventDefault();
  const title = $('#a-title').value.trim();
  if (!title) { toast('제목을 입력해 주세요'); return; }
  const date = $('#a-date').value || new Date().toISOString().slice(0, 10);
  const month = monthOf(date);
  const it = {
    id: uid('usr'), date, category: $('#a-cat').value, title,
    summary: $('#a-summary').value.trim(), action: $('#a-action').value.trim(),
    status: 'pending', source_ai: $('#a-source').value
  };
  if (!S.months.has(month)) {
    S.months.set(month, { items: [], env: null, salt: null });
    if (!manifestMonth(month)) {
      S.manifest.months.unshift({ month, parts: [{ file: `data/${month}.enc.json`, count: 0 }], counts: { pending: 0, done: 0, discarded: 0 } });
      S.manifest.months.sort((a, b) => (a.month < b.month ? 1 : -1));
    }
  }
  S.months.get(month).items.push(it);
  S.manifest.months.find(m => m.month === month).counts = countStatuses(S.months.get(month).items);
  closeSheets();
  if (S.filter.month !== 'all' && S.filter.month !== month) setFilter({ month });
  setStatus(it.id, 'pending') // no-op guard
  render();
  saveMonth(month, '새 항목');
  toast('항목을 추가했어요');
}
async function sendMemo() {
  if (S.memoMode === 'grok') return grokAsk();
  if (S.memoMode === 'vooy') return vooyCard();
  const text = $('#memo-text').value.trim();
  if (!text) { toast('내용을 입력해 주세요'); return; }
  const tags = Array.from(new Set((text.match(/@(오니|그록봇|부이|all)/g) || [])));
  S.memos.unshift({ id: uid('msg'), at: nowISO(), atLabel: stamp(), from: S.memoAuthor, text, tags });
  $('#memo-text').value = '';
  renderMemo();
  await saveMemo('새 메모');
  toast('남겼어요');
}

/* 카드 생성(그록·부이 공통) */
function addCard({ title, summary, category, source }) {
  const date = new Date().toISOString().slice(0, 10);
  const month = monthOf(date);
  if (!S.months.has(month)) {
    S.months.set(month, { items: [], env: null, salt: null });
    if (!manifestMonth(month)) {
      S.manifest.months.unshift({ month, parts: [{ file: `data/${month}.enc.json`, count: 0 }], counts: { pending: 0, done: 0, discarded: 0 } });
      S.manifest.months.sort((a, b) => (a.month < b.month ? 1 : -1));
    }
  }
  const it = {
    id: uid(source === '부이' ? 'vooy' : 'grok'), date, category: category || 'daily',
    title: title.slice(0, 80), summary: summary.slice(0, 800), action: '',
    status: 'pending', source_ai: source
  };
  S.months.get(month).items.push(it);
  manifestMonth(month).counts = countStatuses(S.months.get(month).items);
  saveMonth(month, source + ' 카드');
  render();
  return it;
}
function firstTitle(text, max) {
  const lines = text.split(/\n+/).map(s => s.replace(/^[\-*#>·\s]+/, '').trim()).filter(Boolean);
  let t = lines[0] || text;
  if (t.length > (max || 54)) t = t.slice(0, max || 54) + '…';
  return t;
}
async function grokAsk() {
  const text = $('#memo-text').value.trim();
  if (!text) { toast('무엇을 물을까요?'); return; }
  if (!S.xai) { toast('설정에서 xAI API 키를 먼저 넣어 주세요'); openSheet('#sheet'); $('#xai').focus(); return; }
  const btn = $('#memo-send'); const old = btn.textContent;
  btn.disabled = true; btn.textContent = '묻는 중…';
  try {
    const r = await fetch('https://api.x.ai/v1/chat/completions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + S.xai },
      body: JSON.stringify({
        model: S.xaiModel || 'grok-3-mini', temperature: 0.4,
        messages: [
          { role: 'system', content: '너는 김서현 대표의 비서다. 한국어로 짧고 실무적으로 답한다. 모르면 모른다고 하고 추측·과장은 하지 않는다.' },
          { role: 'user', content: text }
        ]
      })
    });
    if (!r.ok) { const t = await r.text(); throw new Error('xAI ' + r.status + ' ' + t.slice(0, 90)); }
    const j = await r.json();
    const ans = ((j.choices && j.choices[0] && j.choices[0].message && j.choices[0].message.content) || '').trim();
    if (!ans) throw new Error('빈 답변');
    const cat = $('#memo-cat').value || 'daily';
    S.memos.unshift({
      id: uid('msg'), at: nowISO(), atLabel: stamp(), from: '그록봇',
      text: 'Q. ' + text + '\n\n' + ans, tags: ['@all']
    });
    $('#memo-text').value = '';
    addCard({ title: '그록 — ' + firstTitle(text, 44), summary: ans, category: cat, source: '그록봇' });
    renderMemo();
    await saveMemo('그록 답변');
    toast('그록 답변을 작업실 카드로 넣었어요');
  } catch (e) {
    toast('그록 호출 실패 — ' + e.message);
  } finally { btn.disabled = false; btn.textContent = old; }
}
async function vooyCard() {
  const raw = $('#memo-text').value.trim();
  if (!raw) { toast('부이 답변을 붙여넣어 주세요'); return; }
  const cat = $('#memo-cat').value || 'daily';
  const title = '부이 — ' + firstTitle(raw, 44);
  S.memos.unshift({ id: uid('msg'), at: nowISO(), atLabel: stamp(), from: '부이', text: raw.slice(0, 600), tags: ['@all'] });
  addCard({ title, summary: raw, category: cat, source: '부이' });
  $('#memo-text').value = '';
  renderMemo();
  await saveMemo('부이 붙여넣기');
  toast('부이 답변을 카드로 만들었어요');
}

/* ── 잠금 / 온보딩 ──────────────────────────── */
function lockScreen(msg) {
  $('#lock').classList.remove('hidden');
  S.unlocked = false;
  S.priv = null; S.pub = null; S.pass = null;
  setSync('locked');
  if (msg) { $('#lock-sub').textContent = msg; }
}
async function unlock(pass) {
  const err = $('#lock-err');
  err.classList.add('hidden');
  const newest = (S.manifest.months || [])[0];
  if (!newest) throw new Error('금고가 아직 준비되지 않았어요.');
  const probe = await fetchJSON(baseFile(newest.month));
  if (!probe) throw new Error('금고 파일을 찾을 수 없어요.');
  if (probe.stage === 'bootstrap') {
    // 이 브라우저에서 이미 비밀번호를 설정했을 수 있음 (PAT 없이 로컬 저장한 경우)
    const lk = lsGet(LS.keystore);
    if (lk) {
      let ks = null, priv = null;
      try { ks = JSON.parse(lk); priv = await openKeystore(pass, ks); } catch (e) { priv = null; }
      if (priv) {
        const cachedRaw = lsGet(cacheKey(newest.month));
        if (cachedRaw) {
          const cached = JSON.parse(cachedRaw);
          S.mode = 'ready'; S.priv = priv; S.keystore = ks; S.pub = await importPub(ks.publicJwk);
          const localPayload = await openRsa(cached, priv);
          S.months.set(newest.month, { items: localPayload.items || [], env: cached, salt: null });
          await loadMemo();
          S.unlocked = true; S.localUsed = true; S.filter.month = newest.month;
          $('#lock').classList.add('hidden');
          setSync('local', '로컬 저장(미반영)');
          render(); showSyncBanner();
          return;
        }
      }
    }
    const payload = await openPassword(pass, probe);
    S.mode = 'bootstrap'; S.pass = pass;
    S.months.set(newest.month, { items: payload.items || [], env: probe, salt: probe.kdf.salt });
    await loadMemo();
  } else {
    const ks = await loadKeystore();
    if (!ks) throw new Error('이 기기에 키스토어가 없어요. 처음 설정한 기기에서 열거나 키스토어를 올려주세요.');
    const priv = await openKeystore(pass, ks);
    S.priv = priv; S.keystore = ks;
    S.pub = await importPub(ks.publicJwk);
    S.mode = 'ready';
    const payload = await openRsa(probe, priv);
    S.months.set(newest.month, { items: payload.items || [], env: probe, salt: null });
    await loadMemo();
  }
  S.unlocked = true;
  S.filter.month = newest.month;
  await preferCache(S.months.get(newest.month), newest.month);
  $('#lock').classList.add('hidden');
  setSync(S.pat ? 'saved' : 'local', S.localUsed ? '로컬 저장(미반영)' : null);
  render();
  if (S.mode === 'bootstrap') $('#onboard').classList.remove('hidden');
}
async function loadKeystore() {
  const local = lsGet(LS.keystore);
  try {
    const remote = await fetchJSON(CONFIG.keystore);
    if (remote) return remote;
  } catch (e) {}
  return local ? JSON.parse(local) : null;
}
async function completeOnboarding(pass) {
  const { kp, keystore } = await makeKeystore(pass);
  const months = (S.manifest.months || []).map(m => m.month);

  // 1) 임시 코드로 아직 안 불러온 달을 먼저 모두 복호화 (S.pass 유지 상태)
  for (const month of months) {
    const rec = await ensureMonth(month);
    const want = (manifestMonth(month) || {}).parts || [];
    const expected = want.reduce((n, p) => n + (p.count || 0), 0);
    if (!rec || (expected > 0 && !rec.items.length)) {
      throw new Error(month + ' 달을 복호화하지 못했어요. 잠금을 풀고 다시 시도해 주세요.');
    }
  }

  S.priv = kp.privateKey; S.pub = kp.publicKey; S.keystore = keystore;

  // 2) 모든 달을 공개키 구조로 다시 잠급니다 (임시 코드 폐기).
  for (const month of months) {
    const rec = S.months.get(month);
    if (!rec) continue;
    const env = await sealRsa({ schema: 'secretary-hq/month', month, items: rec.items }, S.pub, 'month', month);
    rec.env = env;
    const m = manifestMonth(month);
    m.parts = [{ file: `data/${month}.enc.json`, count: rec.items.length, updatedAt: env.updatedAt }];
    m.counts = countStatuses(rec.items);
  }
  const memoEnv = await sealRsa({ schema: 'secretary-hq/memo', messages: S.memos }, S.pub, 'memo', null);
  S.memoEnv = memoEnv;
  S.manifest.memo = { parts: [{ file: 'data/memo.enc.json', count: S.memos.length, updatedAt: memoEnv.updatedAt }] };
  S.manifest.updatedAt = nowISO();
  S.mode = 'ready'; S.pass = null;

  // PAT 없이 닫아도 새로고침 후 자기 비밀번호로 열 수 있게 로컬 암호문 사본을 남긴다.
  months.forEach(m => { const rec = S.months.get(m); if (rec && rec.env) lsSet(cacheKey(m), JSON.stringify(rec.env)); });
  lsSet(cacheKey(null), JSON.stringify(memoEnv));

  if (!S.pat) {
    lsSet(LS.keystore, JSON.stringify(keystore));
    $('#onboard').classList.add('hidden');
    render();
    setSync('local');
    showSyncBanner();
    toast('비밀번호를 설정했어요. GitHub 연결하면 다른 기기에서도 열 수 있어요.');
    return;
  }
  try {
    setSync('saving');
    await queue(() => ghPutSafe(CONFIG.keystore, keystore, 'hq: keystore (초기 설정)'));
    await queue(() => ghPutSafe(CONFIG.pubkey, keystore.publicJwk, 'hq: public key'));
    for (const month of months) {
      const rec = S.months.get(month);
      if (rec && rec.env) await queue(() => ghPutSafe(`data/${month}.enc.json`, rec.env, `hq: ${month} 재잠금`));
    }
    if (S.memoEnv) await queue(() => ghPutSafe('data/memo.enc.json', S.memoEnv, 'hq: memo 재잠금'));
    await queue(() => ghPutSafe(CONFIG.manifest, S.manifest, 'hq: manifest (초기 설정)'));
    setSync('saved');
    $('#onboard').classList.add('hidden');
    render();
    toast('설정 완료. 임시 코드는 이제 무효입니다.');
  } catch (e) {
    setSync('error');
    lsSet(LS.keystore, JSON.stringify(keystore));
    toast('GitHub 반영 실패 — 키스토어를 브라우저에 보관했어요. 설정에서 “지금 올리기”를 눌러 주세요.');
    $('#onboard').classList.add('hidden');
    render();
    showSyncBanner();
  }
}
function showSyncBanner() {
  const b = $('#inbox-banner');
  b.classList.remove('hidden');
  b.innerHTML = `<span>아직 GitHub에 올리지 않았어요. 이 브라우저에만 저장됩니다.</span><button id="banner-sync">올리기</button>`;
  $('#banner-sync').onclick = () => { openSheet('#sheet'); $('#pat').focus(); };
}

/* ── 시트 ───────────────────────────────────── */
function openSheet(sel) { $(sel).classList.remove('hidden'); }
function closeSheets() { $$('.sheet-wrap').forEach(s => s.classList.add('hidden')); }
async function pushAll() {
  if (!S.pat) { toast('PAT를 먼저 입력해 주세요'); return; }
  if (S.mode !== 'ready') { toast('먼저 내 비밀번호를 설정해 주세요'); return; }
  try {
    setSync('saving');
    await loadAllMonths();
    const months = (S.manifest.months || []).map(m => m.month);
    for (const month of months) {
      const rec = S.months.get(month);
      const env = await sealRsa({ schema: 'secretary-hq/month', month, items: rec.items }, S.pub, 'month', month);
      rec.env = env;
      const m = manifestMonth(month);
      m.parts = [{ file: `data/${month}.enc.json`, count: rec.items.length, updatedAt: env.updatedAt }];
      m.counts = countStatuses(rec.items);
      await queue(() => ghPutSafe(`data/${month}.enc.json`, env, `hq: ${month} 업로드`));
    }
    const memoEnv = await sealRsa({ schema: 'secretary-hq/memo', messages: S.memos }, S.pub, 'memo', null);
    S.memoEnv = memoEnv;
    S.manifest.memo = { parts: [{ file: 'data/memo.enc.json', count: S.memos.length, updatedAt: memoEnv.updatedAt }] };
    S.manifest.updatedAt = nowISO();
    await queue(() => ghPutSafe('data/memo.enc.json', memoEnv, 'hq: memo 업로드'));
    if (S.keystore) await queue(() => ghPutSafe(CONFIG.keystore, S.keystore, 'hq: keystore'));
    if (S.keystore) await queue(() => ghPutSafe(CONFIG.pubkey, S.keystore.publicJwk, 'hq: public key'));
    await queue(() => ghPutSafe(CONFIG.manifest, S.manifest, 'hq: manifest'));
    setSync('saved');
    toast('GitHub에 올렸어요');
    $('#inbox-banner').classList.add('hidden');
  } catch (e) { setSync('error'); toast('올리기 실패 — ' + e.message); }
}
function download(name, obj) {
  const blob = new Blob([JSON.stringify(obj, null, 1)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob); a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
}

/* ── 이벤트 연결 ────────────────────────────── */
function wire() {
  renderAgents();

  $('#lock-form').addEventListener('submit', async e => {
    e.preventDefault();
    const btn = e.submitter || $('#lock-form button');
    const pass = $('#lock-pass').value;
    if (!pass) return;
    btn.disabled = true; btn.textContent = '여는 중…';
    try {
      await unlock(pass);
      $('#lock-err').classList.add('hidden');
    } catch (err) {
      const box = $('#lock-err');
      box.textContent = /OperationError|DataError|decrypt/i.test(err.name + ' ' + err.message)
        ? '비밀번호가 맞지 않아요.' : (err.message || '열 수 없어요.');
      box.classList.remove('hidden');
    } finally { btn.disabled = false; btn.textContent = '열기'; }
  });

  $('#onboard-form').addEventListener('submit', async e => {
    e.preventDefault();
    const p1 = $('#np1').value, p2 = $('#np2').value;
    const err = $('#onboard-err');
    err.classList.add('hidden');
    if (p1.length < 10) { err.textContent = '10자 이상으로 정해 주세요.'; err.classList.remove('hidden'); return; }
    if (p1 !== p2) { err.textContent = '두 번 입력한 비밀번호가 달라요.'; err.classList.remove('hidden'); return; }
    const btn = e.submitter || $('#onboard-form button[type=submit]');
    btn.disabled = true; btn.textContent = '설정 중…';
    try { await completeOnboarding(p1); }
    catch (ex) { err.textContent = '설정 실패: ' + ex.message; err.classList.remove('hidden'); }
    finally { btn.disabled = false; btn.textContent = '설정하고 잠그기'; }
  });
  $('#np1').addEventListener('input', () => {
    const v = $('#np1').value;
    let score = Math.min(4, Math.floor(v.length / 4));
    if (/[0-9]/.test(v) && /[a-zA-Z]/.test(v)) score = Math.min(4, score + 1);
    if (/[^a-zA-Z0-9]/.test(v)) score = Math.min(4, score + 1);
    $('#meter-bar').style.width = (score * 25) + '%';
    $('#meter-bar').style.background = score < 2 ? '#c98a6a' : (score < 3 ? '#cfa14e' : '#7f9a55');
  });
  $('#onboard-later').onclick = () => $('#onboard').classList.add('hidden');

  $('#q').addEventListener('input', e => {
    S.filter.q = e.target.value;
    $('#q-clear').classList.toggle('hidden', !e.target.value);
    renderList();
  });
  $('#q-clear').onclick = () => { $('#q').value = ''; S.filter.q = ''; $('#q-clear').classList.add('hidden'); renderList(); };
  $('#status-seg').addEventListener('click', e => {
    const b = e.target.closest('.seg-btn');
    if (b) setFilter({ status: b.dataset.status });
  });
  $('#f-source').onchange = e => setFilter({ source: e.target.value });
  $('#f-month').onchange = e => setFilter({ month: e.target.value });
  $('#btn-reset').onclick = () => {
    $('#q').value = ''; $('#q-clear').classList.add('hidden');
    $('#f-source').value = 'all';
    setFilter({ status: 'pending', cat: 'all', q: '', source: 'all', month: (S.manifest.months[0] || {}).month });
  };

  $('#btn-settings').onclick = () => {
    $('#xai').value = S.xai || '';
    $('#xai-model').value = S.xaiModel || 'grok-3-mini';
    $('#xai-state').textContent = S.xai ? '연결됨 · ' + (S.xaiModel || 'grok-3-mini') : '연결 안 됨';
    $('#pat').value = S.pat || '';
    $('#pat-state').textContent = S.pat ? '연결됨 · ' + CONFIG.owner + '/' + CONFIG.repo : '연결 안 됨 (읽기 전용)';
    $('#pw-note').textContent = S.mode === 'ready' ? '여기서 바로 바꿀 수 있어요. 바꾸면 키스토어가 다시 잠깁니다.' : '먼저 내 비밀번호를 설정해 주세요.';
    openSheet('#sheet');
  };
  $$('[data-close]').forEach(b => b.onclick = closeSheets);
  $('#btn-memo').onclick = () => { openSheet('#memo'); renderMemo(); };
  $('#btn-add').onclick = openAdd;
  $('#btn-add-top').onclick = openAdd;
  $('#add-form').addEventListener('submit', addItem);
  $('#memo-send').onclick = sendMemo;

  $$('#memo-mode .mode').forEach(b => b.onclick = () => { S.memoMode = b.dataset.mode; renderMemo(); });

  $('#xai-save').onclick = () => {
    const k = $('#xai').value.trim();
    if (!k) return;
    S.xai = k; lsSet(LS.xai, k);
    const m = $('#xai-model').value.trim() || 'grok-3-mini';
    S.xaiModel = m; lsSet(LS.xaiModel, m);
    $('#xai-state').textContent = '연결됨 · ' + m;
    toast('xAI 키를 저장했어요 (이 브라우저에만)');
  };
  $('#xai-clear').onclick = () => {
    S.xai = null; lsDel(LS.xai); $('#xai').value = '';
    $('#xai-state').textContent = '연결 안 됨';
    toast('xAI 키를 지웠어요');
  };

  $('#pat-save').onclick = async () => {
    const v = $('#pat').value.trim();
    if (!v) return;
    S.pat = v; lsSet(LS.pat, v);
    $('#pat-state').textContent = '연결됨 · ' + CONFIG.owner + '/' + CONFIG.repo;
    setSync('dirty');
    toast('PAT를 저장했어요. 이제 상태 변경이 바로 커밋됩니다.');
  };
  $('#pat-clear').onclick = () => {
    S.pat = null; lsDel(LS.pat); $('#pat').value = '';
    $('#pat-state').textContent = '연결 안 됨 (읽기 전용)';
    setSync('local'); toast('PAT를 지웠어요');
  };
  $('#push-all').onclick = pushAll;

  $('#pw-save').onclick = async () => {
    const p1 = $('#cp1').value, p2 = $('#cp2').value;
    if (S.mode !== 'ready') { toast('먼저 내 비밀번호를 설정해 주세요'); return; }
    if (p1.length < 10) { toast('10자 이상으로 정해 주세요'); return; }
    if (p1 !== p2) { toast('두 번 입력이 달라요'); return; }
    try {
      const privJwk = await crypto.subtle.exportKey('jwk', S.priv);
      const salt = rand(16);
      const kek = await deriveKek(p1, salt);
      const { iv, box } = await aesEnc(kek, JSON.stringify(privJwk));
      S.keystore.kdf = { name: 'PBKDF2', hash: 'SHA-256', iterations: ITER, salt: b64(salt) };
      S.keystore.cipher = { name: 'AES-GCM', iv };
      S.keystore.wrappedPrivateKey = box;
      lsSet(LS.keystore, JSON.stringify(S.keystore));
      if (S.pat) await queue(() => ghPutSafe(CONFIG.keystore, S.keystore, 'hq: 비밀번호 변경'));
      $('#cp1').value = ''; $('#cp2').value = '';
      toast('비밀번호를 바꿨어요');
    } catch (e) { toast('변경 실패: ' + e.message); }
  };
  $('#dl-keys').onclick = () => {
    const ks = S.keystore || (lsGet(LS.keystore) ? JSON.parse(lsGet(LS.keystore)) : null);
    if (!ks) { toast('아직 키스토어가 없어요'); return; }
    download('keystore.json', ks);
  };
  $('#dl-pub').onclick = () => {
    const ks = S.keystore || (lsGet(LS.keystore) ? JSON.parse(lsGet(LS.keystore)) : null);
    if (!ks) { toast('아직 공개키가 없어요'); return; }
    download('public_key.jwk', ks.publicJwk);
  };
  $('#btn-lock').onclick = () => { closeSheets(); location.reload(); };
  $('#btn-wipe').onclick = () => {
    lsDel(LS.pat); lsDel(LS.keystore);
    Object.keys(localStorage).filter(k => k.indexOf('hq.cache.') === 0).forEach(k => lsDel(k));
    toast('이 브라우저의 흔적을 지웠어요. 새로고침합니다.');
    setTimeout(() => location.reload(), 900);
  };

  document.addEventListener('keydown', e => { if (e.key === 'Escape') closeSheets(); });
  window.addEventListener('pagehide', () => {
    Object.keys(S.timers).forEach(m => { clearTimeout(S.timers[m]); saveMonth(m, '마감 저장'); });
  });
}

/* ── 시작 ───────────────────────────────────── */
async function start() {
  wire();
  S.pat = lsGet(LS.pat);
  S.xai = lsGet(LS.xai);
  S.xaiModel = lsGet(LS.xaiModel) || 'grok-3-mini';
  lockScreen();
  try {
    S.manifest = await fetchJSON(CONFIG.manifest);
    if (!S.manifest || !(S.manifest.months || []).length) {
      $('#lock-sub').textContent = '금고가 아직 준비되지 않았어요.';
      return;
    }
    S.filter.month = S.manifest.months[0].month;
    const probe = await fetchJSON(baseFile(S.manifest.months[0].month));
    if (probe && probe.stage === 'bootstrap') {
      $('#lock-sub').innerHTML = lsGet(LS.keystore)
        ? '이 기기에서 설정한 비밀번호를 입력해 주세요'
        : '초기 임시 코드를 입력해 주세요';
    } else {
      $('#lock-sub').innerHTML = '비밀번호를 입력해 주세요';
    }
    if (lsGet(LS.pat)) setSync('locked', '연결 대기');
  } catch (e) {
    $('#lock-sub').textContent = '불러오지 못했어요: ' + e.message;
  }
}
start();
