import * as C from './core.js';
import { T, CHECKS, LEVELS } from './i18n.js';
{
const $ = (id) => document.getElementById(id);
const te = new TextEncoder();
const KEY = 'kinlattice.v1';
let store = {};
try { store = JSON.parse(localStorage.getItem(KEY) || '{}') || {}; } catch { store = {}; }
const save = () => { try { localStorage.setItem(KEY, JSON.stringify(store)); } catch {} };
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// ---------- Language ----------
let lang = document.documentElement.dataset.l === 'es' ? 'es' : 'en';
const t = (k, ...a) => { const v = (T[lang] && T[lang][k]) ?? T.en[k]; return typeof v === 'function' ? v(...a) : v; };
const meters = [];
function applyStatic() {
  document.documentElement.lang = lang; document.documentElement.dataset.l = lang;
  const suf = lang === 'es' ? 'Es' : 'En';
  for (const el of document.querySelectorAll('[data-ph-en]')) el.placeholder = el.dataset['ph' + suf];
  for (const el of document.querySelectorAll('[data-al-en]')) el.setAttribute('aria-label', el.dataset['al' + suf]);
  for (const b of document.querySelectorAll('[data-setl]')) b.setAttribute('aria-pressed', String(b.dataset.setl === lang));
}
function setLang(l) {
  lang = l; try { localStorage.setItem('kinlattice.lang', l); } catch {}
  applyStatic(); renderChecks(); drawDial(); famView(); gen(); safeWord();
  for (const u of meters) u();
}
for (const b of document.querySelectorAll('[data-setl]')) b.addEventListener('click', () => setLang(b.dataset.setl));

// ---------- Tabs ----------
const TABS = ['level', 'vault', 'family', 'passwords', 'protocol', 'design'];
function show(name) {
  if (!TABS.includes(name)) name = 'level';
  for (const x of TABS) { $('p-' + x).hidden = x !== name; $('t-' + x).setAttribute('aria-selected', String(x === name)); }
  if (name === 'level') drawDial();
}
for (const x of TABS) $('t-' + x).addEventListener('click', () => { location.hash = x; show(x); });
window.addEventListener('hashchange', () => show(location.hash.slice(1)));

// ---------- Copy and download ----------
async function copy(btn, text) {
  const old = btn.dataset.html || (btn.dataset.html = btn.innerHTML);
  try { await navigator.clipboard.writeText(text); btn.textContent = t('copied'); }
  catch { btn.textContent = t('copyFail'); }
  setTimeout(() => (btn.innerHTML = old), 1800);
}
let dl = null;
const offline = !window.claude;
document.body.classList.toggle('can-dl', offline);
(async () => {
  try { dl = window.claude?.use ? await window.claude.use('downloads') : null; } catch { dl = null; }
  document.body.classList.toggle('can-dl', !!dl || offline);
})();
async function download(name, data, note) {
  try {
    if (dl) { await dl.save({ filename: name, data: new Blob([data]) }); return; }
    const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([data])); a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
  } catch (e) {
    const code = e && e.code;
    if (note) note.textContent = code === 'declined' ? t('dlDeclined') : code === 'rejected_extension' ? t('dlExt') : t('dlFail');
  }
}
const readFile = (f) => new Promise((ok, ko) => { const r = new FileReader(); r.onload = () => ok(new Uint8Array(r.result)); r.onerror = ko; r.readAsArrayBuffer(f); });
const readText = (f) => new Promise((ok, ko) => { const r = new FileReader(); r.onload = () => ok(r.result); r.onerror = ko; r.readAsText(f); });
const kb = (n) => Math.max(1, Math.round(n / 1024)) + ' KB';

// ---------- Password meter ----------
const MIN_BITS = 50;
function meter(inp, out) {
  const upd = () => {
    const b = C.estimateBits(inp.value), pct = Math.min(100, (b / 90) * 100);
    const lvl = b < MIN_BITS ? 'bad' : b < 70 ? 'mid' : 'good';
    out.innerHTML = inp.value ? `<span class="bar ${lvl}"><i style="width:${pct}%"></i></span><span>${t('meter', b, esc(C.crackTime(b, lang)), b < MIN_BITS)}</span>` : '';
  };
  inp.addEventListener('input', upd); upd(); meters.push(upd); return upd;
}
function strong(inp, msgEl) {
  if (C.estimateBits(inp.value) < MIN_BITS) { msgEl.textContent = t('weakPw'); return false; }
  return true;
}
function genInto(inp, upd) { inp.value = C.passphrase(7, '-', lang).text; inp.type = 'text'; upd(); }
function eyeToggle(btn, inp) { btn.addEventListener('click', () => { inp.type = inp.type === 'password' ? 'text' : 'password'; btn.classList.toggle('on', inp.type === 'text'); }); }
function progress(el) { return (p) => { el.hidden = false; el.firstElementChild.style.width = Math.round(p * 100) + '%'; }; }

// ---------- 1. My level ----------
store.checks = store.checks || {};
const crypt = $('crypto');
crypt.checked = !!store.crypto;
const pick = (pair) => (lang === 'es' ? pair[1] : pair[0]);
function renderChecks() {
  $('checks').innerHTML = CHECKS.filter((c) => c.id !== 'crypto' || crypt.checked).map((c) => `<fieldset><legend>${pick(c.name)}</legend>${c.items.map(([id, w, en, es]) => { const [title, how] = lang === 'es' ? es : en; return `<label class="chk"><input type="checkbox" id="c-${id}" data-id="${id}" ${store.checks[id] ? 'checked' : ''}><span><b>${title}</b>${how ? `<small>${how}</small>` : ''}</span><em>+${w}</em></label>`; }).join('')}</fieldset>`).join('');
}
function score() {
  let got = 0, tot = 0; const miss = [];
  for (const c of CHECKS) {
    if (c.id === 'crypto' && !crypt.checked) continue;
    for (const [id, w, en, es] of c.items) { tot += w; if (store.checks[id]) got += w; else miss.push([w, (lang === 'es' ? es : en)[0]]); }
  }
  return { pct: Math.round((got / tot) * 100), miss: miss.sort((a, b) => b[0] - a[0]).slice(0, 3) };
}
function drawDial() {
  const s = $('dial'); const W = s.clientWidth, H = s.clientHeight; if (!W) return;
  const { pct, miss } = score();
  const R = Math.min(W, H) / 2 - 8, cx = W / 2, cy = H / 2;
  let ticks = '';
  for (let i = 0; i < 100; i++) {
    const a = (i / 100) * Math.PI * 2 - Math.PI / 2, big = i % 10 === 0;
    const r1 = R * (big ? 0.80 : 0.86), r2 = R * 0.93;
    ticks += `<line x1="${cx + r1 * Math.cos(a)}" y1="${cy + r1 * Math.sin(a)}" x2="${cx + r2 * Math.cos(a)}" y2="${cy + r2 * Math.sin(a)}" class="${i < pct ? 'on' : 'off'}" stroke-width="${big ? 3 : 2}"/>`;
    if (big && R > 110) { const rl = R * 0.70; ticks += `<text x="${cx + rl * Math.cos(a)}" y="${cy + rl * Math.sin(a) + 5}" class="tl">${i}</text>`; }
  }
  const knob = R * (R > 110 ? 0.56 : 0.72);
  s.innerHTML = `<circle cx="${cx}" cy="${cy}" r="${R}" class="rim"/><circle cx="${cx}" cy="${cy}" r="${R * 0.96}" class="face"/>${ticks}<circle cx="${cx}" cy="${cy}" r="${knob}" class="knob"/><circle cx="${cx}" cy="${cy}" r="${knob * 0.86}" class="knob2"/><path d="M${cx - 9} ${cy - R - 2} L${cx + 9} ${cy - R - 2} L${cx} ${cy - R + 14}Z" class="mark"/><text x="${cx}" y="${cy + knob * 0.28}" class="num" style="font-size:${Math.round(knob * 0.78)}px">${pct}</text><text x="${cx}" y="${cy + knob * 0.62}" class="of">${t('of100')}</text>`;
  const lv = pick(LEVELS.find(([m]) => pct >= m)[1]);
  $('lvl').textContent = lv[0]; $('lvlt').textContent = lv[1];
  $('urg').innerHTML = miss.length ? miss.map(([, x]) => `<li>${x}</li>`).join('') : `<li>${t('nothingLeft')}</li>`;
}
const dialObs = new ResizeObserver(drawDial); dialObs.observe($('dial'));
$('checks').addEventListener('change', (e) => { const id = e.target.dataset.id; if (!id) return; store.checks[id] = e.target.checked; save(); drawDial(); });
crypt.addEventListener('change', () => { store.crypto = crypt.checked; save(); renderChecks(); drawDial(); });
$('reset-checks').addEventListener('click', () => { store.checks = {}; save(); renderChecks(); drawDial(); });

// ---------- 2. Vault ----------
const vMode = () => document.querySelector('input[name=vmode]:checked').value;
document.querySelectorAll('input[name=vmode]').forEach((r) => r.addEventListener('change', () => { $('v-textbox').hidden = vMode() !== 'text'; $('v-filebox').hidden = vMode() !== 'file'; }));
const vUpd = meter($('v-pw'), $('v-meter'));
eyeToggle($('v-eye'), $('v-pw'));
$('v-gen').addEventListener('click', () => genInto($('v-pw'), vUpd));
let vLastName = '';
$('v-enc').addEventListener('click', async () => {
  const msg = $('v-msg'); msg.textContent = '';
  if (!strong($('v-pw'), msg)) return;
  let payload;
  if (vMode() === 'text') {
    if (!$('v-text').value) { msg.textContent = t('emptyText'); return; }
    payload = C.packPayload({ data: te.encode($('v-text').value) }); vLastName = t('noteName');
  } else {
    const f = $('v-file').files[0]; if (!f) { msg.textContent = t('pickFile'); return; }
    if (f.size > 25e6) { msg.textContent = t('maxSize'); return; }
    payload = C.packPayload({ kind: 'file', name: f.name, mime: f.type, data: await readFile(f) }); vLastName = f.name;
  }
  $('v-enc').disabled = true; msg.textContent = t('hardening');
  try {
    const out = await C.vaultEncrypt($('v-pw').value, payload, progress($('v-prog')));
    $('v-out').value = C.armor(out); $('v-outbox').hidden = false; msg.textContent = t('encDone');
  } catch (e) { msg.textContent = t('err') + e.message; }
  C.wipe(payload); $('v-enc').disabled = false; $('v-prog').hidden = true;
});
$('v-copy').addEventListener('click', (e) => copy(e.currentTarget, $('v-out').value));
$('v-dl').addEventListener('click', () => download(vLastName + '.kinlattice.txt', $('v-out').value, $('v-msg')));
eyeToggle($('d-eye'), $('d-pw'));
$('d-file').addEventListener('change', async () => { const f = $('d-file').files[0]; if (f) $('d-in').value = await readText(f); });
let dFile = null;
$('d-dec').addEventListener('click', async () => {
  const msg = $('d-msg'); msg.textContent = ''; $('d-res').hidden = true; $('d-filebox').hidden = true; $('d-text').hidden = true;
  let bytes;
  try { bytes = C.dearmor($('d-in').value); } catch { msg.textContent = t('notBlock'); return; }
  if (C.kindOf(bytes) === C.TYPES.MSG) { msg.textContent = t('isMsg'); return; }
  if (C.kindOf(bytes) !== C.TYPES.VAULT) { msg.textContent = t('isPub'); return; }
  $('d-dec').disabled = true; msg.textContent = t('checking');
  try {
    const p = C.unpackPayload(await C.vaultDecrypt($('d-pw').value, bytes, progress($('d-prog'))));
    $('d-res').hidden = false; msg.textContent = t('opened');
    if (p.kind === 'text') { $('d-text').hidden = false; $('d-text').value = new TextDecoder().decode(p.data); }
    else { dFile = p; $('d-filebox').hidden = false; $('d-fname').textContent = p.name + ' · ' + kb(p.data.length); }
  } catch (e) { msg.textContent = e.message === 'BAD_KEY' ? t('badKey') : t('damaged'); }
  $('d-dec').disabled = false; $('d-prog').hidden = true;
});
$('d-save').addEventListener('click', () => dFile && download(dFile.name, dFile.data, $('d-msg')));

// ---------- 3. Family ----------
let me = null, pendingSeed = null, mySeed = null, delArm = -1;
store.contacts = store.contacts || [];
const contacts = () => store.contacts.map((b) => { try { return C.parsePublic(C.unb64(b)); } catch { return null; } }).filter(Boolean);
const fpw = (fp) => C.fpWords(fp, lang).join(' · ');
function renderWords(seed) { $('w-grid').innerHTML = C.seedToWords(seed, lang).split(' ').map((w, i) => `<li><small>${i + 1}</small>${w}</li>`).join(''); }
function famView() {
  $('f-none').hidden = !!(store.id || me || pendingSeed);
  $('f-words').hidden = !pendingSeed;
  $('f-locked').hidden = !(store.id && !me && !pendingSeed);
  $('f-open').hidden = !me || !!pendingSeed;
  if (store.id) $('f-lname').textContent = store.id.name;
  if (pendingSeed) renderWords(pendingSeed);
  if (me) {
    $('f-name').textContent = me.name;
    $('f-fp').textContent = fpw(me.fp); $('f-code').textContent = C.fpCode(me.fp);
    $('f-pub').value = C.armor(C.publicCode(me));
  } else $('f-pub').value = '';
  const cs = contacts();
  $('f-list').innerHTML = cs.length ? cs.map((c, i) => `<li><div><b class="cn"></b><span class="cf"></span></div><button class="ghost" data-del="${i}">${t('remove')}</button></li>`).join('') : `<li class="empty">${t('noContacts')}</li>`;
  $('f-list').querySelectorAll('li:not(.empty)').forEach((li, i) => { li.querySelector('.cn').textContent = cs[i].name; li.querySelector('.cf').textContent = fpw(cs[i].fp) + ' · ' + C.fpCode(cs[i].fp); });
  $('s-to').innerHTML = (me ? `<option value="me">${t('myself')}</option>` : '') + cs.map((c, i) => `<option value="${i}"></option>`).join('');
  [...$('s-to').options].forEach((o) => { if (o.value !== 'me') o.textContent = cs[+o.value].name + ' · ' + C.fpWords(cs[+o.value].fp, lang).slice(0, 2).join(' '); });
  document.querySelectorAll('.need-key').forEach((el) => el.classList.toggle('locked', !me));
}
const nUpd = meter($('n-pw'), $('n-meter'));
eyeToggle($('n-eye'), $('n-pw'));
$('n-gen').addEventListener('click', () => genInto($('n-pw'), nUpd));
async function storeIdentity(seed, name, pw, msg, btn) {
  btn.disabled = true; msg.textContent = t('genKeys');
  try {
    const box = await C.vaultEncrypt(pw, C.packPayload({ data: seed }), progress($('n-prog')));
    store.id = { name, box: C.b64(box) }; save();
    me = C.identityFromSeed(seed, name); mySeed = seed.slice(); msg.textContent = '';
  } catch (e) { msg.textContent = t('err') + e.message; }
  btn.disabled = false; $('n-prog').hidden = true;
}
$('n-create').addEventListener('click', async () => {
  const msg = $('n-msg'); msg.textContent = '';
  const name = $('n-name').value.trim(); if (!name) { msg.textContent = t('needName'); return; }
  if (!strong($('n-pw'), msg)) return;
  const restore = $('n-restore').value.trim();
  let seed;
  if (restore) { try { seed = C.wordsToSeed(restore); } catch { msg.textContent = t('badWords'); return; } }
  else seed = C.newSeed();
  await storeIdentity(seed, name, $('n-pw').value, msg, $('n-create'));
  if (me && !restore) pendingSeed = seed;
  $('n-pw').value = ''; $('n-restore').value = ''; nUpd(); famView();
});
$('w-done').addEventListener('click', () => { if (!$('w-ok').checked) { $('w-msg').textContent = t('tickBox'); return; } pendingSeed = null; $('w-ok').checked = false; $('w-grid').innerHTML = ''; $('w-msg').textContent = ''; famView(); });
eyeToggle($('u-eye'), $('u-pw'));
$('u-open').addEventListener('click', async () => {
  const msg = $('u-msg'); msg.textContent = ''; $('u-open').disabled = true;
  try {
    const p = C.unpackPayload(await C.vaultDecrypt($('u-pw').value, C.unb64(store.id.box), progress($('u-prog'))));
    mySeed = p.data; me = C.identityFromSeed(mySeed, store.id.name); $('u-pw').value = ''; famView();
  } catch { msg.textContent = t('wrongPw'); }
  $('u-open').disabled = false; $('u-prog').hidden = true;
});
$('f-lock').addEventListener('click', () => { if (me) C.wipe(me.xsk, me.ksk, me.dsk); C.wipe(mySeed); me = null; mySeed = null; famView(); });
$('f-show').addEventListener('click', () => { if (!mySeed) return; pendingSeed = mySeed; famView(); });
$('u-forget').addEventListener('click', (e) => {
  const b = e.currentTarget; b.dataset.html = b.dataset.html || b.innerHTML;
  if (delArm !== -2) { delArm = -2; b.textContent = t('forgetConfirm'); return; }
  delete store.id; save(); delArm = -1; b.innerHTML = b.dataset.html; famView();
});
$('f-pcopy').addEventListener('click', (e) => copy(e.currentTarget, $('f-pub').value));
$('f-pdl').addEventListener('click', () => me && download(t('pubFile') + me.name.replace(/[^\p{L}\d]+/gu, '-') + '.txt', $('f-pub').value, $('f-msg')));
$('f-list').addEventListener('click', (e) => {
  const i = e.target.dataset.del; if (i === undefined) return;
  if (delArm !== +i) { delArm = +i; e.target.textContent = t('sure'); return; }
  store.contacts.splice(+i, 1); save(); delArm = -1; famView();
});
$('a-add').addEventListener('click', () => {
  const msg = $('a-msg');
  try {
    const bytes = C.dearmor($('a-in').value); const k = C.parsePublic(bytes);
    if (me && C.fpHex(k.fp) === C.fpHex(me.fp)) { msg.textContent = t('ownKey'); return; }
    if (contacts().some((c) => C.fpHex(c.fp) === C.fpHex(k.fp))) { msg.textContent = t('already', k.name); return; }
    store.contacts.push(C.b64(bytes)); save(); $('a-in').value = '';
    msg.textContent = t('added', k.name, fpw(k.fp));
    famView();
  } catch { msg.textContent = t('notPub'); }
});
$('s-enc').addEventListener('click', async () => {
  const msg = $('s-msg'); msg.textContent = '';
  if (!me) { msg.textContent = t('openFirst'); return; }
  const v = $('s-to').value; if (!v) { msg.textContent = t('addFirst'); return; }
  const to = v === 'me' ? me : contacts()[+v];
  const f = $('s-file').files[0];
  let payload;
  if (f) { if (f.size > 25e6) { msg.textContent = t('maxSize'); return; } payload = C.packPayload({ kind: 'file', name: f.name, mime: f.type, data: await readFile(f) }); }
  else if ($('s-text').value) payload = C.packPayload({ data: te.encode($('s-text').value) });
  else { msg.textContent = t('writeMsg'); return; }
  try {
    $('s-out').value = C.armor(C.familyEncrypt(me, to, payload)); $('s-outbox').hidden = false;
    msg.textContent = t('sent', to.name);
  } catch (e) { msg.textContent = t('err') + e.message; }
});
$('s-copy').addEventListener('click', (e) => copy(e.currentTarget, $('s-out').value));
$('s-dl').addEventListener('click', () => download(t('msgFile'), $('s-out').value, $('s-msg')));
$('r-file').addEventListener('change', async () => { const f = $('r-file').files[0]; if (f) $('r-in').value = await readText(f); });
let rFile = null;
$('r-dec').addEventListener('click', () => {
  const msg = $('r-msg'), res = $('r-res'); msg.textContent = ''; res.hidden = true;
  if (!me) { msg.textContent = t('openFirst'); return; }
  try {
    const r = C.familyDecrypt(me, C.dearmor($('r-in').value), contacts());
    const p = C.unpackPayload(r.payload);
    res.hidden = false; res.className = 'res ' + (r.verified ? 'ok' : 'bad');
    $('r-who').textContent = r.verified ? t('verified', r.sender.name) : t('unverified', fpw(r.senderFp));
    $('r-text').hidden = p.kind !== 'text'; $('r-filebox').hidden = p.kind === 'text';
    if (p.kind === 'text') $('r-text').value = new TextDecoder().decode(p.data);
    else { rFile = p; $('r-fname').textContent = p.name + ' · ' + kb(p.data.length); }
  } catch (e) { msg.textContent = t('e_' + e.message) || t('cantOpen'); }
});
$('r-save').addEventListener('click', () => rFile && download(rFile.name, rFile.data, $('r-msg')));

// ---------- 4. Passwords ----------
const gMode = () => document.querySelector('input[name=gmode]:checked').value;
let lastMode = '';
function gen() {
  const words = gMode() === 'words';
  if (lastMode !== gMode()) { $('g-len').min = words ? 4 : 12; $('g-len').max = words ? 12 : 64; $('g-len').value = words ? 7 : 20; lastMode = gMode(); }
  $('g-opts').hidden = words; $('g-sepbox').hidden = !words;
  const n = +$('g-len').value;
  const r = words ? C.passphrase(n, $('g-sep').value, lang) : C.randomPassword(n, { lower: $('g-l').checked, upper: $('g-u').checked, digits: $('g-d').checked, symbols: $('g-s').checked });
  $('g-out').textContent = r.text;
  $('g-lenv').textContent = n + ' ' + t(words ? 'words' : 'chars');
  $('g-bits').textContent = t('bitsOf', r.bits);
  $('g-time').textContent = C.crackTime(r.bits, lang);
  $('g-bar').style.width = Math.min(100, (r.bits / 128) * 100) + '%';
}
document.querySelectorAll('#g-form input, #g-form select').forEach((el) => el.addEventListener('input', gen));
$('g-new').addEventListener('click', gen);
$('g-copy').addEventListener('click', (e) => copy(e.currentTarget, $('g-out').textContent));
meter($('k-in'), $('k-meter'));

// ---------- 5. Protocol ----------
function safeWord() { $('sw').textContent = C.passphrase(2, ' ', lang).text; }
$('sw-new').addEventListener('click', safeWord);
$('pr-copy').addEventListener('click', (e) => copy(e.currentTarget, t('protoTitle') + '\n' + [...document.querySelectorAll('#rules li.' + lang)].map((li, i) => (i + 1) + '. ' + li.textContent.replace(/\s+/g, ' ').trim()).join('\n') + '\n\n' + t('phones')));

applyStatic(); renderChecks(); famView(); gen(); safeWord();
show(location.hash.slice(1));
}
