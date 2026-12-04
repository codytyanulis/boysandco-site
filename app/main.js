// Boards web dashboard (notes 252, 263, 264). Static page; talks only to the Boards Supabase project.
// Everything on the server is encrypted; this page decrypts in the browser with a key approved from the app.

import * as C from './crypto.js';
import { readXLSX, writeXLSX, readCSV, writeCSV } from './xlsx.js';
import { scrub, flightDataHeader } from './scrub.js';

const SUPABASE_URL = 'https://ietmngulhidenyzhjuqj.supabase.co';
const SUPABASE_KEY = 'sb_publishable__9topZ8tFu9eg5nd2h6TmQ_L8e6Ok9x';
const sb = window.supabase.createClient(SUPABASE_URL, SUPABASE_KEY, {
  auth: { persistSession: true, detectSessionInUrl: true, flowType: 'pkce' },
});

const S = { uid: '', UID: '', email: '', id: null, boards: [], roles: {}, keys: {}, tab: 'log', poll: null };

// ---------- helpers ----------

const $ = (sel) => document.querySelector(sel);
function el(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) e.setAttribute(k, v === true ? '' : v);
  }
  for (const k of kids.flat()) if (k != null && k !== false) e.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return e;
}
const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
function fmtDate(d) {
  if (!d) return '';
  const x = typeof d === 'string' ? new Date(d.length === 10 ? d + 'T12:00:00' : d) : d;
  if (isNaN(x)) return '';
  return `${MON[x.getMonth()]} ${String(x.getDate()).padStart(2, '0')}, ${x.getFullYear()}`;
}
function fmtTime(d) {
  const x = new Date(d);
  return `${String(x.getHours()).padStart(2, '0')}:${String(x.getMinutes()).padStart(2, '0')}`;
}
const h1 = (n) => (Math.round(n * 10) / 10).toFixed(1);
function stamp() {
  const d = new Date();
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}T${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
}
function codeOf(fp) { return fp.toUpperCase().match(/.{1,4}/g).join('-'); }
function setMain(...kids) { const m = $('#main'); m.replaceChildren(...kids); }
function note(text, cls = 'note') { return el('p', { class: cls }, text); }
const personal = () => S.boards.find((b) => b.kind === 'personal');
const orgs = () => S.boards.filter((b) => b.kind === 'org');

// ---------- server ----------

async function filesLike(bid, pattern, cols = 'path,updated_at') {
  const { data, error } = await sb.from('board_files').select(cols).eq('board_id', bid).like('path', pattern);
  if (error) throw error;
  return data || [];
}

async function bodies(bid, paths) {
  const out = [];
  for (let i = 0; i < paths.length; i += 20) {
    const { data, error } = await sb.from('board_files').select('path,data,updated_at,updated_by').eq('board_id', bid).in('path', paths.slice(i, i + 20));
    if (error) throw error;
    out.push(...(data || []));
  }
  return out;
}

async function put(bid, path, data) {
  const row = { board_id: bid, path, data, updated_at: new Date().toISOString(), updated_by: S.uid };
  const { error } = await sb.from('board_files').upsert(row, { onConflict: 'board_id,path' });
  if (error) throw error;
}

async function del(bid, path) {
  await sb.from('board_files').delete().eq('board_id', bid).eq('path', path);
}

/** Side files ("x-…", board key) whose name starts with prefix: [{path, name, data, updated_at}] */
async function sideFiles(bid, prefix) {
  const key = S.keys[bid];
  if (!key) return [];
  const heads = await filesLike(bid, 'x-%');
  const rows = await bodies(bid, heads.map((h) => h.path));
  const out = [];
  for (const r of rows) {
    try {
      const o = await C.open(r.data, key);
      if (o.name.startsWith(prefix)) out.push({ path: r.path, name: o.name, data: o.data, updated_at: r.updated_at });
    } catch (_) { /* not ours */ }
  }
  return out.sort((a, b) => a.updated_at.localeCompare(b.updated_at));
}

async function putSide(bid, name, bytes) {
  const key = S.keys[bid];
  await put(bid, await C.remotePath('x-', name, key), await C.seal(name, bytes, key));
}

async function sideJSON(bid, name) {
  const f = (await sideFiles(bid, name)).filter((x) => x.name === name).pop();
  return f ? JSON.parse(new TextDecoder().decode(f.data)) : null;
}

// ---------- sign in ----------

function showSignIn(msg = '') {
  $('#who').textContent = '';
  let email = '';
  const emailIn = el('input', { type: 'email', placeholder: 'Email', autocomplete: 'email', required: true });
  const codeIn = el('input', { inputmode: 'numeric', placeholder: 'Code from the email', autocomplete: 'one-time-code', maxlength: '12' });
  const status = note(msg);
  const codeForm = el('form', { class: 'stack hidden', onsubmit: async (e) => {
    e.preventDefault();
    status.textContent = 'Checking…';
    const { error } = await sb.auth.verifyOtp({ email, token: codeIn.value.replace(/\s/g, ''), type: 'email' });
    if (error) status.textContent = error.message;
  } }, codeIn, el('button', { type: 'submit' }, 'Sign in'));
  const emailForm = el('form', { class: 'stack', onsubmit: async (e) => {
    e.preventDefault();
    email = emailIn.value.trim();
    status.textContent = 'Sending…';
    const { error } = await sb.auth.signInWithOtp({ email, options: { shouldCreateUser: false } });
    if (error) { status.textContent = error.message; return; }
    status.textContent = 'Code sent to ' + email + '.';
    codeForm.classList.remove('hidden');
    codeIn.focus();
  } }, emailIn, el('button', { type: 'submit' }, 'Email me a code'));
  const google = el('button', { class: 'secondary', onclick: async () => {
    const { error } = await sb.auth.signInWithOAuth({ provider: 'google', options: { redirectTo: location.origin + location.pathname } });
    if (error) status.textContent = error.message;
  } }, 'Sign in with Google');
  const apple = el('button', { class: 'secondary', onclick: async () => {
    const { error } = await sb.auth.signInWithOAuth({ provider: 'apple', options: { redirectTo: location.origin + location.pathname } });
    if (error) status.textContent = error.message;
  } }, 'Sign in with Apple');
  setMain(el('section', { class: 'card narrow' },
    el('h2', {}, 'Sign in'),
    note('Use the same account as FlightBoard or StandsBoard. New accounts are made in the app.'),
    emailForm, codeForm, el('div', { class: 'or' }, 'or'), apple, google, status,
    el('p', { class: 'warn' }, 'Government computers may block this site. Check with your S6/security office before using CAFRS reports on a commercial service, even encrypted.')));
}

// ---------- keys ----------

async function loadBoards() {
  const { data: boards, error } = await sb.from('boards').select('id,name,kind,created_by');
  if (error) throw error;
  S.boards = boards || [];
  const { data: roles } = await sb.from('board_members').select('board_id,role').eq('user_id', S.uid);
  S.roles = {};
  for (const r of roles || []) S.roles[r.board_id] = r.role;
}

async function postKeyAndUnwrap() {
  const wpath = `w-${S.UID}-${S.id.fp}`;
  const kpath = `k-${S.UID}-${S.id.fp}`;
  S.keys = {};
  for (const b of S.boards) {
    const have = await filesLike(b.id, `w-${S.UID}-%`);
    if (!have.some((h) => h.path === wpath)) await put(b.id, wpath, S.id.pubB64);
    const k = await bodies(b.id, [kpath]);
    if (k[0]) {
      try { S.keys[b.id] = await C.unwrap(k[0].data, S.id.priv, b.id); } catch (_) { /* stale wrap */ }
    }
  }
}

function showWaiting() {
  const missing = S.boards.filter((b) => !S.keys[b.id]).map((b) => (b.kind === 'personal' ? 'Personal' : b.name));
  setMain(el('section', { class: 'card narrow' },
    el('h2', {}, 'Approve this browser'),
    note('On your iPhone or iPad, open FlightBoard or StandsBoard → Profile/Me → Account → Web dashboard – approve a browser. Approve only if the app shows this code:'),
    el('div', { class: 'code' }, codeOf(S.id.fp)),
    note(missing.length ? 'Waiting for: ' + missing.join(', ') : ''),
    note('This page checks every few seconds.')));
}

async function start(session) {
  clearInterval(S.poll);
  S.uid = session.user.id;
  S.UID = S.uid.toUpperCase();
  S.email = session.user.email || '';
  $('#who').replaceChildren(el('span', {}, S.email), el('button', { class: 'link', onclick: () => sb.auth.signOut() }, 'Sign out'));
  setMain(note('Loading…'));
  try {
    S.id = await C.identity(S.UID);
    await loadBoards();
    if (!S.boards.length) { setMain(note('No boards yet. Sign in once in FlightBoard or StandsBoard first.')); return; }
    await postKeyAndUnwrap();
  } catch (e) { setMain(note('Couldn\'t load: ' + (e.message || e), 'warn')); return; }
  if (!Object.keys(S.keys).length) {
    showWaiting();
    S.poll = setInterval(async () => {
      try { await postKeyAndUnwrap(); } catch (_) { return; }
      if (Object.keys(S.keys).length) { clearInterval(S.poll); renderApp(); }
    }, 8000);
    return;
  }
  renderApp();
}

// ---------- app ----------

const TABS = [
  ['log', 'My log'], ['unit', 'Unit status'], ['upload', 'Upload'], ['push', 'Unit flights'], ['browser', 'This browser'],
];

function renderApp() {
  const isAdmin = orgs().some((o) => S.roles[o.id] === 'admin' && S.keys[o.id]);
  const nav = el('nav', { class: 'tabs' }, TABS.filter(([k]) => k !== 'push' || isAdmin).map(([k, t]) =>
    el('button', { class: S.tab === k ? 'on' : '', onclick: () => { S.tab = k; renderApp(); } }, t)));
  $('#nav').replaceChildren(nav);
  const view = { log: viewLog, unit: viewUnit, upload: viewUpload, push: viewPush, browser: viewBrowser }[S.tab] || viewLog;
  setMain(note('Loading…'));
  view().catch((e) => setMain(note('Error: ' + (e.message || e), 'warn')));
}

function needPersonal() {
  const p = personal();
  if (!p || !S.keys[p.id]) { setMain(note('Your personal board isn\'t approved for this browser yet – approve it again in the app.', 'warn')); return null; }
  return p;
}

// ---- My log (note 252 phase 2, read-only) ----

async function viewLog() {
  const p = needPersonal();
  if (!p) return;
  const snap = await sideJSON(p.id, 'WebDash-FB.json');
  if (!snap) {
    setMain(el('section', { class: 'card' }, el('h2', {}, 'My log'),
      note('Nothing here yet. Open FlightBoard on your phone (signed in) after approving this browser – it sends a read-only copy of your log.')));
    return;
  }
  const flights = snap.flights || [];
  const years = [...new Set(flights.map((f) => f.d.slice(0, 4)))].sort().reverse();
  const yearSel = el('select', {}, el('option', { value: '' }, 'All years'), years.map((y) => el('option', { value: y }, y)));
  const acSel = el('select', {}, el('option', { value: '' }, 'All aircraft'), [...new Set(flights.map((f) => f.ac))].sort().map((a) => el('option', { value: a }, a)));
  const out = el('div');
  const now = Date.now();
  const since = (days) => flights.filter((f) => now - new Date(f.d + 'T12:00:00').getTime() <= days * 86400000).reduce((s, f) => s + f.hrs, 0);
  const tiles = el('div', { class: 'tiles' }, [30, 60, 90, 180, 365].map((d) => el('div', { class: 'tile' }, el('b', {}, h1(since(d))), el('span', {}, `last ${d} days`))),
    el('div', { class: 'tile' }, el('b', {}, h1(flights.reduce((s, f) => s + f.hrs, 0))), el('span', {}, 'all logged')));
  function draw() {
    const list = flights.filter((f) => (!yearSel.value || f.d.startsWith(yearSel.value)) && (!acSel.value || f.ac === acSel.value));
    const byAc = {};
    const byMode = {};
    for (const f of list) {
      byAc[f.ac] = (byAc[f.ac] || 0) + f.hrs;
      for (const [m, v] of Object.entries(f.m || {})) byMode[m] = (byMode[m] || 0) + v;
    }
    const sums = el('p', { class: 'sums' }, `${list.length} flights · ${h1(list.reduce((s, f) => s + f.hrs, 0))} hrs · `
      + Object.entries(byAc).map(([a, v]) => `${a} ${h1(v)}`).join(' · ') + ' · '
      + Object.entries(byMode).map(([m, v]) => `${m} ${h1(v)}`).join(' · '));
    const table = el('table', {}, el('thead', {}, el('tr', {}, ['Date', 'Aircraft', 'Tail', 'Duty', 'Seat', 'Hours', 'Conditions', 'Route', 'Mission'].map((t) => el('th', {}, t)))),
      el('tbody', {}, list.slice(0, 1000).map((f) => el('tr', {},
        el('td', {}, fmtDate(f.d)), el('td', {}, f.ac), el('td', {}, f.tail), el('td', {}, f.duty), el('td', {}, f.seat),
        el('td', { class: 'num' }, h1(f.hrs)), el('td', {}, Object.entries(f.m || {}).map(([m, v]) => `${m} ${h1(v)}`).join(' ')),
        el('td', {}, [f.from, f.to].filter(Boolean).join(' → ')), el('td', {}, f.mission)))));
    out.replaceChildren(sums, el('div', { class: 'scroll' }, table), list.length > 1000 ? note('First 1,000 shown.') : '');
  }
  yearSel.onchange = draw;
  acSel.onchange = draw;
  draw();
  setMain(el('section', { class: 'card' }, el('h2', {}, 'My log'),
    note(`Read-only copy from FlightBoard · ${fmtDate(snap.made)} ${fmtTime(snap.made)}`), tiles,
    el('div', { class: 'row' }, yearSel, acSel), out));
}

// ---- Unit status (note 252 phase 1, read-only) ----

async function viewUnit() {
  const p = needPersonal();
  if (!p) return;
  const snap = await sideJSON(p.id, 'WebDash-SB.json');
  if (!snap) {
    setMain(el('section', { class: 'card' }, el('h2', {}, 'Unit status'),
      note('Nothing here yet. Open StandsBoard (signed in) after approving this browser – it sends a read-only copy of your roster status.')));
    return;
  }
  const people = snap.people || [];
  const filt = el('select', {}, ['All', 'Overdue', 'Due soon', 'Closeout / semi'].map((t) => el('option', { value: t }, t)));
  const search = el('input', { type: 'search', placeholder: 'Name' });
  const out = el('div');
  const MONTHS = ['', 'Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  function draw() {
    const q = search.value.trim().toUpperCase();
    let list = people.filter((x) => !q || x.name.toUpperCase().includes(q));
    if (filt.value === 'Overdue') list = list.filter((x) => x.overDays > 0 || x.items.some((i) => i.lvl === 'overdue'));
    if (filt.value === 'Due soon') list = list.filter((x) => x.items.some((i) => i.lvl === 'due'));
    if (filt.value === 'Closeout / semi') list = list.filter((x) => x.tags.length);
    list.sort((a, b) => b.overDays - a.overDays || a.name.localeCompare(b.name));
    const table = el('table', {}, el('thead', {}, el('tr', {}, ['Name', 'Aircraft', 'RL', 'Duties', 'Birth month', 'Tags', 'Overdue APART', 'Open items'].map((t) => el('th', {}, t)))),
      el('tbody', {}, list.map((x) => el('tr', { class: x.overDays > 0 ? 'bad' : '' },
        el('td', {}, x.name, x.dnif ? el('span', { class: 'pill' }, 'DNIF') : ''),
        el('td', {}, x.ac), el('td', {}, 'RL' + x.rl), el('td', {}, x.duties.join(' ')), el('td', {}, MONTHS[x.bm] || ''),
        el('td', {}, x.tags.map((t) => el('span', { class: 'pill ' + (/OVERDUE/.test(t) ? 'red' : /CLOSEOUT/.test(t) ? 'purple' : 'blue') }, t))),
        el('td', {}, x.overDays > 0 ? `${x.overDays} days: ${x.overMissing.join(', ')}` : ''),
        el('td', {}, x.items.slice(0, 6).map((i) => el('div', { class: 'lvl-' + i.lvl }, `${i.t}${i.due ? ' · ' + fmtDate(i.due) : ''}`)))))));
    out.replaceChildren(note(`${list.length} of ${people.length} people`), el('div', { class: 'scroll' }, table));
  }
  filt.onchange = draw;
  search.oninput = draw;
  draw();
  setMain(el('section', { class: 'card' }, el('h2', {}, 'Unit status'),
    note(`Read-only copy from StandsBoard · ${fmtDate(snap.made)} ${fmtTime(snap.made)}`), el('div', { class: 'row' }, filt, search), out));
}

// ---- Upload (note 263) ----

function orgKey() {
  const ids = orgs().filter((o) => S.keys[o.id]).map((o) => o.id.toUpperCase()).sort();
  if (!ids.length) return null;
  return S.keys[orgs().find((o) => o.id.toUpperCase() === ids[0]).id];
}

/** Cleans one file in the browser. Returns { name, bytes, report } – nothing has left the computer yet. */
async function prepare(file, forSB) {
  const ext = file.name.split('.').pop().toLowerCase();
  const base = file.name.replace(/[\/\\]/g, '_');
  if (ext === 'pdf') return { name: base, bytes: new Uint8Array(await file.arrayBuffer()), report: ['PDF sent as is – don\'t upload a PDF that shows a DoD ID or date of birth.'] };
  if (ext === 'csv') {
    const book = readCSV(await file.text());
    const r = await scrub(book, forSB ? orgKey() : null);
    return { name: base, bytes: new TextEncoder().encode(writeCSV(r.sheets[0])), report: r.report };
  }
  if (ext === 'xlsx' || ext === 'xlsm') {
    const book = await readXLSX(await file.arrayBuffer());
    const r = await scrub(book, forSB ? orgKey() : null);
    return { name: base.replace(/\.xlsm$/i, '.xlsx'), bytes: await writeXLSX(r.sheets), report: r.report };
  }
  throw new Error(file.name + ': use .xlsx, .csv or .pdf (old .xls: open in Excel and save as .xlsx).');
}

async function viewUpload() {
  const p = needPersonal();
  if (!p) return;
  const dest = el('select', {}, el('option', { value: 'FB' }, 'FlightBoard – my log'), el('option', { value: 'SB' }, 'StandsBoard – my unit'));
  const input = el('input', { type: 'file', multiple: true, accept: '.xlsx,.xlsm,.csv,.pdf' });
  const list = el('div');
  const ready = [];
  const sendBtn = el('button', { disabled: true, onclick: async () => {
    sendBtn.disabled = true;
    for (const f of ready) {
      const name = `WebInbox-${f.dest}-${stamp()}-${f.name}`;
      try { await putSide(p.id, name, f.bytes); f.status.textContent = 'Sent – open the app and tap Open on the banner.'; }
      catch (e) { f.status.textContent = 'Failed: ' + (e.message || e); }
    }
    ready.length = 0;
  } }, 'Send to the app');
  async function take(files) {
    for (const file of files) {
      const status = el('span', { class: 'note' }, 'Cleaning…');
      const box = el('div', { class: 'file' }, el('b', {}, file.name), ' ', status);
      list.append(box);
      try {
        const out = await prepare(file, dest.value === 'SB');
        ready.push({ ...out, dest: dest.value, status });
        status.textContent = `Ready for ${dest.value === 'SB' ? 'StandsBoard' : 'FlightBoard'} · ${Math.round(out.bytes.length / 1024)} KB`;
        if (out.report.length) box.append(el('ul', {}, out.report.map((t) => el('li', {}, t))));
        else box.append(note('No DoD ID, SSN or date-of-birth columns found.'));
      } catch (e) { status.textContent = e.message || String(e); status.className = 'warn'; }
    }
    sendBtn.disabled = !ready.length;
  }
  input.onchange = () => take([...input.files]);
  const drop = el('div', { class: 'drop' }, 'Drop CAFRS reports here, or ', input);
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => { e.preventDefault(); drop.classList.remove('over'); take([...e.dataTransfer.files]); });
  setMain(el('section', { class: 'card' }, el('h2', {}, 'Upload'),
    note('Flight Data (.xlsx, recommended), 2408-12, Individual Flight Hours, Unit Personnel Roster, 7120/7122, quals and the other reports the app takes. The app reads them with its own importer the next time it opens – you review there.'),
    el('p', { class: 'warn' }, 'Before anything leaves this computer: DoD ID (EDI_PI) and SSN columns are removed (StandsBoard gets a fingerprint instead), dates of birth are cut to the month, and the file is encrypted so only your devices can open it.'),
    el('div', { class: 'row' }, el('label', {}, 'For ', dest)), drop, list, sendBtn));
}

// ---- Unit flights (note 264) ----

function nameKey(last, first) {
  return (String(last).trim() + ', ' + String(first).trim()).toUpperCase();
}

function nameMatches(display, last, first) {
  const words = String(display || '').toUpperCase().split(/[^A-Z]+/).filter((w) => w.length > 1);
  const L = String(last).toUpperCase().trim();
  const F = String(first).toUpperCase().trim();
  return words.includes(L) && words.some((w) => w !== L && F && w[0] === F[0]);
}

async function viewPush() {
  const admin = orgs().filter((o) => S.roles[o.id] === 'admin' && S.keys[o.id]);
  if (!admin.length) { setMain(note('Only org admins can send unit flights.')); return; }
  const org = admin[0];
  const bid = org.id;
  const { data: mem } = await sb.from('board_members').select('user_id,role').eq('board_id', bid);
  const ids = (mem || []).map((m) => m.user_id);
  const { data: profs } = await sb.from('profiles').select('id,display_name').in('id', ids);
  const names = {};
  for (const p of profs || []) names[p.id] = p.display_name || '';
  const members = ids.map((id) => ({ id, UID: id.toUpperCase(), name: names[id] || 'Member ' + id.slice(0, 8) }))
    .sort((a, b) => a.name.localeCompare(b.name));
  const pubRows = await filesLike(bid, 'p-%', 'path,data');
  const pubs = {};
  for (const r of pubRows) {
    const uid = r.path.slice(2, 38);
    (pubs[uid] = pubs[uid] || []).push(r.data);
  }
  const links = (await sideJSON(bid, 'OrgLinks.json')) || [];
  const okey = S.keys[bid];
  const alsoSB = el('input', { type: 'checkbox', checked: true });
  const input = el('input', { type: 'file', accept: '.xlsx' });
  const out = el('div');

  input.onchange = async () => {
    const file = input.files[0];
    if (!file) return;
    out.replaceChildren(note('Reading…'));
    let book;
    try { book = await readXLSX(await file.arrayBuffer()); } catch (e) { out.replaceChildren(note(e.message, 'warn')); return; }
    const sheet = book.sheets.find((s) => flightDataHeader(s.rows));
    if (!sheet) { out.replaceChildren(note('That isn\'t a CAFRS Flight Data export (Reports → Export Flight Data).', 'warn')); return; }
    const hd = flightDataHeader(sheet.rows);
    const col = hd.col;
    const ediCol = col.EDI_PI;
    const groups = new Map();
    for (const row of sheet.rows.slice(hd.row + 1)) {
      const last = row[col.LNAME]?.v || '';
      if (!last) continue;
      const first = row[col.FNAME]?.v || '';
      const fp = ediCol !== undefined ? await C.cafrsFingerprint(row[ediCol]?.v, okey) : null;
      const key = fp || nameKey(last, first);
      if (!groups.has(key)) groups.set(key, { fp, last, first, rank: row[col.RANK]?.v || '', rows: [] });
      groups.get(key).rows.push(row);
    }
    // Columns for each person's file: everything except the ID.
    const keep = sheet.rows[hd.row].map((_, i) => i).filter((i) => i !== ediCol && i !== col.EDI_FP);
    const pick = (r) => keep.map((i) => r[i] || { v: '', n: false });
    const people = [...groups.values()].sort((a, b) => a.last.localeCompare(b.last));
    const rowsUI = people.map((g) => {
      const linked = g.fp ? links.find((l) => l.fp === g.fp) : null;
      let uid = linked ? linked.uid.toLowerCase() : '';
      let how = linked ? 'Linked' : '';
      if (!uid) {
        const hits = members.filter((m) => nameMatches(m.name, g.last, g.first));
        if (hits.length === 1) { uid = hits[0].id; how = 'Check name'; }
      }
      const sel = el('select', {}, el('option', { value: '' }, 'Don\'t send'),
        members.map((m) => el('option', { value: m.id, selected: m.id === uid }, m.name + (pubs[m.UID] ? '' : ' (no app key yet)'))));
      const status = el('span', { class: how === 'Linked' ? 'ok' : 'note' }, how);
      return { g, sel, status, tr: el('tr', {}, el('td', {}, `${g.rank} ${g.last}, ${g.first}`.trim()), el('td', { class: 'num' }, g.rows.length), el('td', {}, sel), el('td', {}, status)) };
    });
    const send = el('button', { onclick: async () => {
      send.disabled = true;
      let sent = 0;
      const newLinks = [...links];
      for (const r of rowsUI) {
        const uid = r.sel.value;
        if (!uid) continue;
        const keys = pubs[uid.toUpperCase()] || [];
        if (!keys.length) { r.status.textContent = 'No app key – they need to open FlightBoard signed in'; continue; }
        try {
          const mine = { name: 'Flight Data', rows: [pick(sheet.rows[hd.row]), ...r.g.rows.map(pick)] };
          const clean = await scrub({ sheets: [mine] }, null);
          const bytes = await writeXLSX(clean.sheets);
          const contentKey = C.randomBytes(32);
          const to = {};
          for (const pub of keys) to[await C.fingerprint(C.unb64(pub))] = await C.wrap(contentKey, pub, bid);
          const box = await C.seal(`UnitFlights-${stamp()}.xlsx`, bytes, contentKey);
          const payload = JSON.stringify({ to, box, rows: r.g.rows.length, from: org.name });
          await put(bid, `u-${uid.toUpperCase()}-${C.hex(C.randomBytes(8))}`, C.b64(new TextEncoder().encode(payload)));
          r.status.textContent = 'Sent';
          r.status.className = 'ok';
          sent++;
          if (r.g.fp && !newLinks.some((l) => l.fp === r.g.fp && l.uid.toLowerCase() === uid)) {
            for (let i = newLinks.length - 1; i >= 0; i--) if (newLinks[i].fp === r.g.fp || newLinks[i].uid.toLowerCase() === uid) newLinks.splice(i, 1);
            newLinks.push({ fp: r.g.fp, uid, name: `${r.g.rank} ${r.g.last}, ${r.g.first}`.trim(), at: new Date().toISOString() });
          }
        } catch (e) { r.status.textContent = 'Failed: ' + (e.message || e); }
      }
      if (newLinks.length !== links.length || newLinks.some((l, i) => l !== links[i])) {
        await putSide(bid, 'OrgLinks.json', new TextEncoder().encode(JSON.stringify(newLinks)));
      }
      let sbNote = '';
      const p = personal();
      if (alsoSB.checked && p && S.keys[p.id]) {
        const clean = await scrub(book, okey);
        await putSide(p.id, `WebInbox-SB-${stamp()}-${file.name.replace(/[\/\\]/g, '_').replace(/\.xlsm$/i, '.xlsx')}`, await writeXLSX(clean.sheets));
        sbNote = ' The whole file (IDs as fingerprints) is waiting in your StandsBoard.';
      }
      done.textContent = `Sent to ${sent} member(s). They get "Unit sent n flights" in FlightBoard and review before anything is added.` + sbNote;
    } }, 'Send to members');
    const done = note('');
    out.replaceChildren(
      note(`${people.length} people · ${ediCol !== undefined ? 'matched by DoD ID fingerprint where linked' : 'no EDI_PI column – matched by name only'}. "Check name" = matched by name: confirm before sending.`),
      el('div', { class: 'scroll' }, el('table', {}, el('thead', {}, el('tr', {}, ['Crewmember', 'Rows', 'Send to', ''].map((t) => el('th', {}, t)))),
        el('tbody', {}, rowsUI.map((r) => r.tr)))),
      el('label', { class: 'row' }, alsoSB, ' Also update my StandsBoard roster hours from this file'), send, done);
  };

  const cleanup = el('button', { class: 'secondary', onclick: async () => {
    const rows = await filesLike(bid, 'u-%', 'path,updated_at,updated_by');
    const old = rows.filter((r) => r.updated_by === S.uid && Date.now() - new Date(r.updated_at).getTime() > 30 * 86400000);
    for (const r of old) await del(bid, r.path);
    cleanup.textContent = `Removed ${old.length} sent file(s) older than 30 days`;
  } }, 'Remove my sent files older than 30 days');

  setMain(el('section', { class: 'card' }, el('h2', {}, 'Unit flights – ' + org.name),
    note('Upload the unit-wide Flight Data export. Each member gets only their own rows, encrypted to their own app – other members can\'t read them. The DoD ID is used here to match people (fingerprint) and never leaves this computer.'),
    note(`${links.length} member(s) linked · ${Object.keys(pubs).length} with an app key. Accepting a join request in StandsBoard links the roster match.`),
    el('div', { class: 'drop' }, 'Flight Data .xlsx: ', input), out, el('hr'), cleanup));
}

// ---- This browser ----

async function viewBrowser() {
  const remove = el('button', { class: 'danger', onclick: async () => {
    if (!confirm('Remove this browser? It forgets its key; you\'d approve it again next time.')) return;
    for (const b of S.boards) {
      await del(b.id, `k-${S.UID}-${S.id.fp}`);
      await del(b.id, `w-${S.UID}-${S.id.fp}`);
    }
    await C.forgetIdentity(S.UID);
    await sb.auth.signOut();
  } }, 'Remove this browser and sign out');
  setMain(el('section', { class: 'card narrow' }, el('h2', {}, 'This browser'),
    el('p', {}, 'Code: ', el('b', { class: 'mono' }, codeOf(S.id.fp))),
    el('ul', {}, S.boards.map((b) => el('li', {}, (b.kind === 'personal' ? 'Personal' : b.name) + ' – ' + (S.keys[b.id] ? 'approved' : 'waiting for approval')))),
    note('Signed in as ' + S.email + '. The key stays in this browser only. Use Remove on a shared or government computer when you\'re done.'),
    remove));
}

// ---------- boot ----------

sb.auth.onAuthStateChange((event, session) => {
  if (event === 'SIGNED_OUT' || !session) { clearInterval(S.poll); S.uid = ''; $('#nav').replaceChildren(); showSignIn(); return; }
  if ((event === 'SIGNED_IN' || event === 'INITIAL_SESSION') && S.uid !== session.user.id) setTimeout(() => start(session), 0);
});
