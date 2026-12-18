// gearloft panel: hash-routed pages over the JSON API, redrawn when the
// server says a capture changed.
import { regMap, links, timeline, columns, split } from './charts.js';

const $ = (sel) => document.querySelector(sel);
const page = $('#page');

const state = {
  token: '',
  meta: null,
  captures: [],
  cid: sessionStorage.getItem('gearloft.capture') || '',
  view: null,
  viewKey: '',
  checks: null,
  devUI: { q: '', worst: false },
  connUI: { q: '' },
  findUI: { level: '', open: new Set() },
  table: {},
  picked: null,
  checkText: '',
  checkResult: null,
};

// --- DOM helper; text is always set as text ----------------------------------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : String(k));
  }
  return el;
}

// --- API -----------------------------------------------------------------------
function withToken(path) {
  if (!state.token) return path;
  return path + (path.includes('?') ? '&' : '?') + 'token=' + encodeURIComponent(state.token);
}

class Unauthorized extends Error {}

async function api(path, opts) {
  const res = await fetch(withToken(path), { cache: 'no-store', ...(opts || {}) });
  if (res.status === 401) throw new Unauthorized();
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || res.statusText);
  return body;
}

const current = () => state.captures.find((c) => c.id === state.cid) || null;

function setTile(id, text, cls) {
  const el = $(`#t-${id}`);
  if (!el) return;
  el.textContent = text;
  el.className = cls || '';
}

async function view() {
  const c = current();
  if (!c) return null;
  const key = c.id + ':' + c.version;
  if (state.view && state.viewKey === key) return state.view;
  state.view = await api(`/api/captures/${c.id}`);
  state.viewKey = key;
  const v = state.view;
  const sm = v.summary;
  setTile('overview', sm.bad ? '!' : sm.warn ? '~' : '✓', sm.bad ? 'bad' : sm.warn ? 'warn' : 'ok');
  setTile('devices', num(v.devices.length));
  setTile('masters', num(v.masters.length));
  setTile('connections', num(v.connections.length));
  setTile('findings', num(v.findings.length), sm.bad ? 'bad' : sm.warn ? 'warn' : '');
  return v;
}

async function checks() {
  if (!state.checks) state.checks = await api('/api/checks');
  return state.checks;
}

const checkFor = (code) => (state.checks || []).find((c) => c.code === code) || { code, level: 'warn', title: code, why: '', fix: '' };

// --- formatting ----------------------------------------------------------------
const num = (n) => Number(n || 0).toLocaleString('en');
const plural = (n, noun, many) => `${num(n)} ${n === 1 ? noun : many || noun + 's'}`;
const clock = (iso) => (iso && !iso.startsWith('0001') ? new Date(iso).toISOString().slice(11, 19) : '–');
const mono = (t) => h('span', { class: 'mono' }, t);
const dash = (v) => (v || v === 0 ? v : h('span', { class: 'muted' }, '–'));

function fmtSecs(sec) {
  if (!(sec > 0)) return '0 s';
  if (sec < 1) return `${Math.round(sec * 1000)} ms`;
  if (sec < 60) return `${sec.toFixed(1)} s`;
  sec = Math.round(sec);
  if (sec < 3600) return `${Math.floor(sec / 60)} min ${sec % 60} s`;
  return `${Math.floor(sec / 3600)} h ${Math.floor((sec % 3600) / 60)} min`;
}

const span = (addr, qty) => (qty > 1 ? `${addr}–${addr + qty - 1}` : String(addr));
const vals = (list) => (list || []).map((v) => (v < 0 ? '?' : v)).join(' ');

function show(...kids) {
  page.replaceChildren(...kids.flat(Infinity).filter((k) => k != null && k !== false));
}

// --- pieces ----------------------------------------------------------------------
function head(title, sub, ...right) {
  return h('header', { class: 'head' },
    h('div', {}, h('h1', {}, title), sub ? h('p', { class: 'sub' }, sub) : null),
    right.length ? h('div', { class: 'head-right' }, right) : null);
}

const back = (href, text) => h('a', { class: 'back', href }, '← ', text);

function noCapture() {
  show(head('No capture yet', 'Load one on the captures page, or start gearloft with a file.'),
    h('p', {}, h('a', { class: 'btn', href: '#/captures' }, 'Go to captures')));
}

const LEVEL = { bad: 'serious', warn: 'warning', info: 'note' };
const level = (lv) => h('span', { class: `lv ${lv || 'none'}` }, LEVEL[lv] || 'fine');

const deviceHref = (key) => `#/device/${encodeURIComponent(key)}`;
const masterHref = (a) => `#/master/${encodeURIComponent(a)}`;
const connHref = (id) => `#/connection/${encodeURIComponent(id)}`;
const deviceLink = (key) => h('a', { href: deviceHref(key), class: 'mono' }, key);
const masterLink = (a) => h('a', { href: masterHref(a), class: 'mono' }, a);
const connLink = (id) => h('a', { href: connHref(id), class: 'mono' }, id);

function chips(list, cls, limit, link) {
  const items = (list || []).slice(0, limit || 99);
  const more = (list || []).length - items.length;
  return h('span', { class: 'chips' }, items.map((x) => (link ? h('a', { class: `chip ${cls || ''}`, href: link(x) }, x) : h('span', { class: `chip ${cls || ''}` }, x))),
    more > 0 ? h('span', { class: 'chip' }, `+${more}`) : null);
}

function table(cols, rows) {
  return h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, cols.map((c) => h('th', { class: c.num ? 'num' : '' }, c.label)))),
    h('tbody', {}, rows.length ? rows : h('tr', {}, h('td', { colspan: cols.length, class: 'muted' }, 'Nothing here.')))));
}

function td(content, cls) { return h('td', { class: cls || '' }, content); }

function kv(list) {
  return h('dl', { class: 'kv' }, list.filter(Boolean).map(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]));
}

function stats(list) {
  return h('dl', { class: 'stats' }, list.filter(Boolean).map(([k, v, cls]) => h('div', { class: cls || '' }, h('dt', {}, k), h('dd', {}, v))));
}

function seg(options, on, set) {
  return h('div', { class: 'seg', role: 'group' }, options.map(([k, label]) => h('button', { 'aria-pressed': String(on === k), onclick: () => set(k) }, label)));
}

function search(value, placeholder, set) {
  const input = h('input', { type: 'search', value, placeholder, 'aria-label': placeholder });
  input.addEventListener('input', () => set(input.value));
  return input;
}

const section = (title, ...kids) => h('section', {}, h('h2', {}, title), kids);
const panel = (...kids) => h('div', { class: 'panel' }, kids);

function findingList(fs) {
  if (!fs.length) return h('p', { class: 'muted' }, 'No findings.');
  return h('ul', { class: 'flist' }, fs.map((f) => h('li', {}, level(f.level), h('div', {}, h('strong', {}, f.title), ' ', subjectOf(f), h('div', { class: 'muted' }, f.detail)))));
}

function subjectOf(f) {
  switch (f.kind) {
    case 'master': return masterLink(f.subject);
    case 'device': return deviceLink(f.subject);
    default: return mono(f.subject);
  }
}

const VERDICT = { bad: 'The process can be changed by the wrong hands', warn: 'Needs attention', info: 'Nothing out of place', '': 'Nothing out of place' };

function worstOf(sm) {
  if (sm.bad) return 'bad';
  if (sm.warn) return 'warn';
  return sm.info ? 'info' : '';
}

function useTable(list, what, link) {
  return table([{ label: what }, { label: 'Requests', num: true }],
    list.map((u) => h('tr', {}, td(link ? link(u.key) : u.key), td(num(u.count), 'num'))));
}

function connTable(list, opts) {
  const o = opts || {};
  return table([{ label: 'Conn' }, { label: 'Started' }, o.noMaster ? null : { label: 'Master' }, { label: 'Server' }, { label: 'Units' },
    { label: 'Requests', num: true }, { label: 'Writes', num: true }, { label: 'Refused', num: true }, { label: 'Unanswered', num: true }, { label: 'Ended' }].filter(Boolean),
  list.map((x) => h('tr', { class: x.worst ? `row-${x.worst}` : '' },
    td(connLink(x.id)),
    td(clock(x.start), 'mono'),
    o.noMaster ? null : td(masterLink(x.master)),
    td([mono(x.server), x.oddPort ? h('span', { class: 'tag warn' }, 'odd port') : null]),
    td(h('span', { class: 'mono small' }, x.units.length > 6 ? `${x.units.slice(0, 6).join(' ')} +${x.units.length - 6}` : x.units.join(' '))),
    td(num(x.requests), 'num'),
    td(x.writes ? h('b', { class: 'lime-text' }, num(x.writes)) : '0', 'num'),
    td(num(x.exceptions), 'num'),
    td(x.unanswered ? h('span', { class: 'warn-text' }, num(x.unanswered)) : '0', 'num'),
    td(h('span', { class: 'small' }, x.ended)))));
}

// --- Overview --------------------------------------------------------------------
function linkGraph(v) {
  const servers = new Map();
  const edges = new Map();
  for (const d of v.devices) {
    const s = servers.get(d.server) || { key: d.server, level: '', units: 0, href: d.key };
    s.units++;
    if (rank(d.worst) > rank(s.level)) s.level = d.worst;
    servers.set(d.server, s);
  }
  for (const c of v.connections) {
    const k = c.master + '|' + c.server;
    const e = edges.get(k) || { from: c.master, to: c.server, count: 0, writes: 0, level: '' };
    e.count += c.requests;
    e.writes += c.writes;
    edges.set(k, e);
  }
  const mw = new Map(v.masters.map((m) => [m.addr, m.worst]));
  for (const e of edges.values()) e.level = mw.get(e.from) || '';
  const ms = v.masters.map((m) => ({ key: m.addr, sub: `${num(m.requests)} req${m.known ? '' : ' · not listed'}`, level: m.worst }));
  const ss = [...servers.values()].map((s) => ({ ...s, sub: plural(s.units, 'unit') }));
  return links(ms, ss, [...edges.values()], masterHref, (k) => `#/devices?server=${encodeURIComponent(k)}`);
}

const rank = (lv) => ({ bad: 3, warn: 2, info: 1 })[lv] || 0;

async function overviewPage() {
  setNav('overview');
  const v = await view();
  if (!v) return noCapture();
  const sm = v.summary;
  const w = worstOf(sm);
  const fns = Object.entries(sm.functions || {}).sort((a, b) => b[1] - a[1]);
  show(
    head(v.info.name, `${fmtSecs(sm.duration)} from ${clock(sm.start)} · ${plural(sm.frames, 'frame')}, ${num(sm.modbusFrames)} carrying Modbus${v.info.live ? ' · live' : ''}`),
    h('div', { class: `verdict v-${w || 'none'}` },
      h('strong', {}, VERDICT[w]),
      h('span', {}, [sm.bad ? plural(sm.bad, 'serious finding') : null, sm.warn ? plural(sm.warn, 'warning') : null, sm.info ? plural(sm.info, 'note') : null].filter(Boolean).join(' · ') || 'no findings'),
      h('a', { href: '#/findings' }, 'See findings →')),
    stats([
      ['Requests', num(sm.requests)],
      ['Writes', num(sm.writes), sm.writes ? 'lime' : ''],
      ['Refused', num(sm.exceptions), sm.exceptions ? 'warn' : ''],
      ['Unanswered', num(sm.unanswered), sm.unanswered ? 'warn' : ''],
      ['Masters', num(sm.masters)],
      ['Devices', num(sm.devices)],
      ['Servers', num(sm.servers)],
      ['Connections', num(sm.connections)],
    ]),
    section('Who talks to whom', h('p', { class: 'muted' }, 'Masters on the left, servers on the right. A thicker line carries more requests, a lime one carries writes and a red one a serious finding.'),
      panel(v.masters.length ? linkGraph(v) : h('p', { class: 'muted' }, 'No Modbus in this capture.'))),
    section('Requests over the capture', panel(columns(v.activity),
      h('div', { class: 'legend' }, h('span', {}, h('i', { class: 'sw req' }), ' requests'), h('span', {}, h('i', { class: 'sw wr' }), ' writes'), h('span', {}, h('i', { class: 'sw ex' }), ' refused')))),
    h('div', { class: 'cols-2' },
      section('Function codes', fns.length ? table([{ label: 'Function' }, { label: 'Requests', num: true }], fns.map(([k, n]) => h('tr', {}, td(k), td(num(n), 'num')))) : h('p', { class: 'muted' }, 'None.'),
        sm.networks.length ? h('p', { class: 'muted small' }, 'Local networks: ', sm.networks.join(', ')) : null),
      section('Worst findings', findingList(v.findings.slice(0, 6)))));
}

// --- Devices ------------------------------------------------------------------------
async function devicesPage(query) {
  setNav('devices');
  const v = await view();
  if (!v) return noCapture();
  const ui = state.devUI;
  const q = new URLSearchParams(query || '');
  if (q.has('server')) ui.q = q.get('server');
  const needle = ui.q.trim().toLowerCase();
  const list = v.devices.filter((d) => (!needle || (d.key + ' ' + (d.label || '') + ' ' + d.masters.join(' ')).toLowerCase().includes(needle)) && (!ui.worst || d.worst));
  const draw = () => devicesPage();
  show(head('Devices', 'Every unit of every server that was sent a request. A server behind a gateway shows one line for each unit.'),
    h('div', { class: 'toolbar' }, search(ui.q, 'Filter by address, unit, identity or master', (x) => { ui.q = x; draw(); }),
      seg([[false, 'All'], [true, 'With findings']], ui.worst, (k) => { ui.worst = k; draw(); })),
    h('div', { class: 'cards' }, list.map((d) => h('a', { class: `card dev ${d.worst ? `edge-${d.worst}` : ''}`, href: deviceHref(d.key) },
      h('div', { class: 'card-top' }, h('span', { class: 'mono strong' }, d.server), h('span', { class: 'unit' }, `unit ${d.unit}`), level(d.worst)),
      h('p', { class: 'muted small' }, d.label || 'identity not read'),
      split([{ n: d.reads, label: 'reads', cls: 'p-read' }, { n: d.writes, label: 'writes', cls: 'p-write' }, { n: d.exceptions, label: 'refused', cls: 'p-ex' }, { n: d.unanswered, label: 'unanswered', cls: 'p-lost' }]),
      h('dl', { class: 'mini' },
        h('div', {}, h('dt', {}, 'requests'), h('dd', {}, num(d.requests))),
        h('div', {}, h('dt', {}, 'writes'), h('dd', {}, num(d.writes))),
        h('div', {}, h('dt', {}, 'masters'), h('dd', {}, num(d.masters.length))),
        h('div', {}, h('dt', {}, 'points'), h('dd', {}, num(Object.values(d.tables).reduce((a, b) => a + b, 0))))))),
    list.length ? null : h('p', { class: 'muted' }, 'No device matches.')));
}

const TABLES = ['coils', 'discrete inputs', 'holding registers', 'input registers'];

async function devicePage(key) {
  setNav('devices');
  const c = current();
  if (!c) return noCapture();
  const v = await view();
  const d = await api(`/api/captures/${c.id}/device?key=${encodeURIComponent(key)}`);
  const tables = TABLES.filter((t) => d.cells.some((x) => x.table === t));
  const tbl = tables.includes(state.table[key]) ? state.table[key] : tables.find((t) => t === 'holding registers') || tables[0];
  const cells = d.cells.filter((x) => x.table === tbl);
  const picked = state.picked && state.picked.key === key && state.picked.table === tbl ? cells.find((x) => x.addr === state.picked.addr) : null;
  const ident = Object.entries(d.identity || {});
  show(back('#/devices', 'Devices'),
    head(h('span', { class: 'mono' }, d.key), `${d.label || 'identity not read'} · ${plural(d.requests, 'request')} from ${clock(d.first)} to ${clock(d.last)}`, level(d.worst)),
    stats([['Reads', num(d.reads)], ['Writes', num(d.writes), d.writes ? 'lime' : ''], ['Refused', num(d.exceptions), d.exceptions ? 'warn' : ''],
      ['Unanswered', num(d.unanswered), d.unanswered ? 'warn' : ''], ['Masters', num(d.masters.length)], ['Points', num(d.cells.length)]]),
    section('Register map',
      tables.length ? [
        h('div', { class: 'toolbar' }, seg(tables.map((t) => [t, t]), tbl, (t) => { state.table[key] = t; devicePage(key); }),
          h('div', { class: 'legend' }, h('span', {}, h('i', { class: 'sw h1' }), h('i', { class: 'sw h3' }), ' read'), h('span', {}, h('i', { class: 'sw w2' }), h('i', { class: 'sw w4' }), ' written'), h('span', {}, h('i', { class: 'sw flag' }), ' against the policy'))),
        panel(regMap(cells, (x) => { state.picked = { key, table: tbl, addr: x.addr }; devicePage(key); }),
          picked ? h('div', { class: 'pick-card' },
            h('strong', {}, `${picked.table} ${picked.addr}`),
            kv([['Last value', picked.value >= 0 ? mono(String(picked.value)) : dash('')], ['Reads', num(picked.reads)], ['Writes', num(picked.writes)],
              ['Written', picked.min >= 0 ? `${picked.min} to ${picked.max}` : dash('')], ['Changes', num(picked.changes)],
              ['Writers', picked.writers.length ? chips(picked.writers, 'mono', 6, masterHref) : dash('')], picked.flag ? ['Note', h('span', { class: 'bad-text' }, picked.flag)] : null]))
            : h('p', { class: 'muted small' }, 'Click a square for its value, readers and writers.')),
        d.cellsOmitted ? h('p', { class: 'muted small' }, `${num(d.cellsOmitted)} more points not shown.`) : null,
      ] : h('p', { class: 'muted' }, 'No coil or register was addressed.')),
    d.history.length ? section('Writes', panel(timeline(d.history, v.summary.start, v.summary.end)),
      table([{ label: 'Time' }, { label: 'Master' }, { label: 'Table' }, { label: 'Address' }, { label: 'Values' }, { label: 'Note' }],
        d.history.slice(0, 120).map((x) => h('tr', { class: x.flag ? 'row-bad' : '' }, td(clock(x.at), 'mono'), td(masterLink(x.master)), td(x.table), td(span(x.addr, x.qty), 'mono'),
          td(h('span', { class: 'mono' }, vals(x.values))), td([x.flag ? h('span', { class: 'bad-text' }, x.flag) : null, x.refused ? h('span', { class: 'warn-text' }, ` refused: ${x.refused}`) : null]))))) : null,
    h('div', { class: 'cols-3' },
      section('Masters', useTable(d.masterUses, 'Master', masterLink)),
      section('Functions', useTable(d.functions, 'Function')),
      section('Identity', ident.length ? kv(ident.map(([k, x]) => [k, x])) : h('p', { class: 'muted' }, 'Never read.'),
        d.exceptionsBy.length ? [h('h3', {}, 'Refused with'), useTable(d.exceptionsBy, 'Exception')] : null)),
    section('Findings', findingList(d.findings)));
}

// --- Masters -------------------------------------------------------------------------
async function mastersPage() {
  setNav('masters');
  const v = await view();
  if (!v) return noCapture();
  show(head('Masters', 'Every host that sent requests. Modbus has no log in: any host that reaches a device can read and write it.'),
    table([{ label: 'Master' }, { label: 'Policy' }, { label: 'Devices' }, { label: 'Requests', num: true }, { label: 'Writes', num: true },
      { label: 'Refused', num: true }, { label: 'Peak writes/s', num: true }, { label: 'Functions' }, { label: '' }],
    v.masters.map((m) => h('tr', { class: m.worst ? `row-${m.worst}` : '' },
      td([masterLink(m.addr), m.local ? null : h('span', { class: 'tag warn' }, 'outside')]),
      td(m.known ? h('span', { class: 'muted' }, 'listed') : h('span', { class: 'tag bad' }, 'not listed')),
      td(chips(m.devices, 'mono', 3, deviceHref)),
      td(num(m.requests), 'num'),
      td(m.writes ? h('b', { class: 'lime-text' }, num(m.writes)) : '0', 'num'),
      td(num(m.exceptions), 'num'),
      td(num(m.peak), 'num'),
      td(h('span', { class: 'small' }, m.functions.slice(0, 3).join(', '), m.functions.length > 3 ? ` +${m.functions.length - 3}` : '')),
      td(level(m.worst))))));
}

async function masterPage(addr) {
  setNav('masters');
  const c = current();
  if (!c) return noCapture();
  await view();
  const d = await api(`/api/captures/${c.id}/masters/${encodeURIComponent(addr)}`);
  show(back('#/masters', 'Masters'),
    head(h('span', { class: 'mono' }, d.addr), `${d.local ? 'inside' : 'outside'} the local networks · ${d.known ? 'listed in the policy' : 'not listed in the policy'} · ${clock(d.first)} to ${clock(d.last)}`, level(d.worst)),
    stats([['Requests', num(d.requests)], ['Writes', num(d.writes), d.writes ? 'lime' : ''], ['Refused', num(d.exceptions), d.exceptions ? 'warn' : ''],
      ['Peak writes', `${num(d.peak)}/s`], ['Devices', num(d.devices.length)]]),
    d.writes ? section('Writes over the capture', panel(columns({ start: d.series.start, step: d.series.step, requests: d.series.counts, writes: d.series.counts }))) : null,
    h('div', { class: 'cols-2' },
      section('Devices', useTable(d.deviceUses, 'Device', deviceLink)),
      section('Functions', useTable(d.funcUses, 'Function'))),
    section('Connections', connTable(d.recent, { noMaster: true })),
    section('Findings', findingList(d.findings)));
}

// --- Connections ------------------------------------------------------------------------
async function connectionsPage() {
  setNav('connections');
  const v = await view();
  if (!v) return noCapture();
  const ui = state.connUI;
  const needle = ui.q.trim().toLowerCase();
  const list = v.connections.filter((x) => !needle || `${x.id} ${x.master} ${x.server} ${x.ended}`.toLowerCase().includes(needle));
  show(head('Connections', 'Each TCP connection that carried Modbus, with its requests and how it ended.'),
    h('div', { class: 'toolbar' }, search(ui.q, 'Filter by master, server or end', (x) => { ui.q = x; connectionsPage(); })),
    connTable(list));
}

async function connectionPage(id) {
  setNav('connections');
  const c = current();
  if (!c) return noCapture();
  await view();
  const d = await api(`/api/captures/${c.id}/connections/${encodeURIComponent(id)}`);
  show(back('#/connections', 'Connections'),
    head(h('span', {}, 'Connection ', h('span', { class: 'mono' }, d.id)), `${d.master} → ${d.server} · ${clock(d.start)} to ${clock(d.end)} · ${d.ended}`, level(d.worst)),
    stats([['Requests', num(d.requests)], ['Writes', num(d.writes), d.writes ? 'lime' : ''], ['Refused', num(d.exceptions), d.exceptions ? 'warn' : ''],
      ['Unanswered', num(d.unanswered), d.unanswered ? 'warn' : ''], ['Answers not asked for', num(d.orphans)]]),
    h('p', {}, 'Master ', masterLink(d.master), ' · units ', d.units.map((u, i) => [i ? ' ' : '', deviceLink(`${d.server}/${u}`)])),
    section('Requests', table([{ label: 'Time' }, { label: 'Id', num: true }, { label: 'Unit', num: true }, { label: 'Request' }, { label: 'Values' }, { label: 'Answer' }, { label: 'Took', num: true }],
      d.transactions.map((t) => h('tr', { class: t.write ? 'row-write' : '' },
        td(clock(t.at), 'mono'), td(String(t.tid), 'num'), td(String(t.unit), 'num'),
        td([t.name, t.table ? h('span', { class: 'mono muted' }, ` ${span(t.addr, t.qty)}`) : null, t.note ? h('span', { class: 'warn-text' }, ` · ${t.note}`) : null]),
        td(h('span', { class: 'mono small' }, vals(t.values))),
        td(t.answer === 'ok' ? h('span', { class: 'ok-text' }, 'ok') : t.answer === 'waiting' ? h('span', { class: 'muted' }, 'waiting') : h('span', { class: 'warn-text' }, t.answer)),
        td(t.answered ? fmtSecs(t.rtt) : '–', 'num')))),
    d.omitted ? h('p', { class: 'muted small' }, `${num(d.omitted)} more requests not kept.`) : null),
    section('Findings', findingList(d.findings)));
}

// --- Findings ------------------------------------------------------------------------------
async function findingsPage(query) {
  setNav('findings');
  const v = await view();
  if (!v) return noCapture();
  await checks();
  const ui = state.findUI;
  const q = new URLSearchParams(query || '');
  if (q.has('level')) ui.level = q.get('level');
  const counts = { bad: 0, warn: 0, info: 0 };
  for (const f of v.findings) counts[f.level]++;
  const list = v.findings.filter((f) => !ui.level || f.level === ui.level);
  const items = list.map((f) => {
    const key = f.code + '|' + f.subject;
    const c = checkFor(f.code);
    const open = ui.open.has(key);
    return h('li', { class: `finding ${f.level}` },
      h('button', { class: 'frow', 'aria-expanded': String(open), onclick: () => { if (open) ui.open.delete(key); else ui.open.add(key); findingsPage(); } },
        level(f.level), h('span', { class: 'ftitle' }, f.title), h('span', { class: 'fsub mono' }, f.subject),
        h('span', { class: 'fcount' }, `×${num(f.count)}`), h('span', { class: 'fwhen mono' }, clock(f.last))),
      open ? h('div', { class: 'fbody' },
        h('p', {}, h('span', { class: 'muted' }, `${f.kind} `), subjectOf(f)), h('p', {}, f.detail),
        f.hosts && f.hosts.length ? h('p', {}, h('span', { class: 'muted' }, 'Hosts: '), chips(f.hosts, 'mono', 8, masterHref)) : null,
        f.devices && f.devices.length ? h('p', {}, h('span', { class: 'muted' }, 'Devices: '), chips(f.devices, 'mono', 8, deviceHref)) : null,
        h('p', { class: 'muted' }, c.why),
        h('p', {}, h('b', {}, 'What to do. '), c.fix),
        h('p', { class: 'muted small' }, `Code ${f.code} · first ${clock(f.first)}, last ${clock(f.last)}`)) : null);
  });
  show(head('Findings', 'Writes the policy forbids and commands that stop devices first, then scans and faults, then things worth knowing. Open one for what it means.'),
    h('div', { class: 'toolbar' }, seg([['', `All ${num(v.findings.length)}`], ['bad', `Serious ${num(counts.bad)}`], ['warn', `Warnings ${num(counts.warn)}`], ['info', `Notes ${num(counts.info)}`]],
      ui.level, (k) => { ui.level = k; findingsPage(); })),
    items.length ? h('ul', { class: 'findings' }, items) : h('p', { class: 'muted' }, 'No findings at this level.'));
}

// --- Policy ---------------------------------------------------------------------------------
async function copyText(btn, text) {
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = 'Copied';
  } catch {
    btn.textContent = 'Copy failed';
  }
  setTimeout(() => { btn.textContent = 'Copy'; }, 1500);
}

const devText = (d) => {
  if (d.any) return '*';
  let x = d.port ? (d.addr.includes(':') ? `[${d.addr}]:${d.port}` : `${d.addr}:${d.port}`) : d.addr;
  if (d.unit >= 0) x += `/${d.unit}`;
  return x;
};
const spanText = (s) => (s.from === 0 && s.to === 65535 ? '*' : s.from === s.to ? String(s.from) : `${s.from}–${s.to}`);

async function policyPage() {
  setNav('policy');
  const pv = await api('/api/policy');
  const c = current();
  const p = pv.policy;
  const inForce = p ? h('section', {},
    h('h2', {}, `In force: ${p.source}`),
    h('div', { class: 'cols-2' },
      kv([
        ['Networks', p.networks.length ? chips(p.networks, 'mono') : 'taken from the capture'],
        ['Masters', p.masters.length ? chips(p.masters, 'mono') : 'any host'],
        ['Diagnostics', p.diagnostics === 'allow' ? 'allowed' : 'restart and listen-only flagged'],
        ['Modbus ports', (p.ports.length ? p.ports : [502]).join(', ')],
        ['Most writes a second', String(p.maxRate || 20)],
      ]),
      h('div', {},
        h('h3', {}, 'Writers'),
        p.writers.length ? table([{ label: 'Device' }, { label: 'Table' }, { label: 'Addresses' }, { label: 'May write' }],
          p.writers.map((w) => h('tr', {}, td(mono(devText(w.device))), td(w.table), td(mono(spanText(w.span))), td(chips(w.prefixes, 'mono', 4)))))
          : h('p', { class: 'muted' }, 'None: anyone may write anything.'),
        h('h3', {}, 'Ranges'),
        p.ranges.length ? table([{ label: 'Device' }, { label: 'Register', num: true }, { label: 'Allowed' }, { label: 'What' }],
          p.ranges.map((r) => h('tr', {}, td(mono(devText(r.device))), td(String(r.addr), 'num'), td(`${r.min} to ${r.max}`), td(dash(r.label)))))
          : h('p', { class: 'muted' }, 'No setpoint is bounded.'))))
    : h('section', {}, h('h2', {}, 'No policy'), h('p', { class: 'muted' }, 'Without a policy gearloft cannot tell who may write what: it still flags diagnostics that stop devices, scans, floods, toggling coils and silent devices. Start it with -policy, or draft one below.'));

  const area = h('textarea', { rows: 9, spellcheck: 'false', 'aria-label': 'Policy to check', placeholder: 'network 192.0.2.0/24\nmaster 192.0.2.5 192.0.2.6\nwriter 192.0.2.10/1 coils 0-15 192.0.2.5\nwriter 192.0.2.10/1 holding 100-199 192.0.2.5 192.0.2.6\nrange 192.0.2.10/1 100 0 1800 pump speed\ndiagnostics deny\nmax-rate 20' });
  area.value = state.checkText;
  const out = h('p', { class: 'status-line' });
  const showResult = () => {
    const r = state.checkResult;
    if (!r) return;
    out.className = r.ok ? 'status-line ok-text' : 'status-line bad-text';
    out.textContent = r.ok ? `Reads fine: ${plural(r.policy.masters.length, 'master')}, ${plural(r.policy.writers.length, 'writer')}, ${plural(r.policy.ranges.length, 'range')}.` : r.error;
  };
  const run = async () => {
    state.checkText = area.value;
    state.checkResult = await api('/api/policy/check', { method: 'POST', body: area.value });
    showResult();
  };
  area.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } });
  showResult();

  let draft = null;
  if (c) {
    const d = await api(`/api/captures/${c.id}/learn`);
    const copy = h('button', { class: 'btn small', onclick: () => copyText(copy, d.text) }, 'Copy');
    draft = h('section', {}, h('div', { class: 'sec-head' }, h('h2', {}, `Drafted from ${c.name}`),
      h('div', {}, copy, ' ', h('button', { class: 'btn small', onclick: () => { area.value = d.text; state.checkText = d.text; area.focus(); } }, 'Edit below'))),
    h('p', { class: 'muted' }, 'The masters seen, who wrote which coils and registers of each device, and a write rate with room to spare. Masters with a serious finding or a scan are left out.'),
    h('pre', { class: 'code-block' }, d.text),
    d.skipped.length ? h('details', {}, h('summary', {}, `Left out ${plural(d.skipped.length, 'host')}`),
      h('ul', { class: 'plain' }, d.skipped.map((x) => h('li', {}, mono(x.what), h('span', { class: 'muted' }, ` · ${x.why}`))))) : null);
  }
  show(head('Policy', 'The local networks, the hosts allowed to be masters, who may write which points of which device, and the bounds of setpoints.'),
    inForce, draft,
    h('section', {}, h('h2', {}, 'Check a policy'), area, h('div', { class: 'row' }, h('button', { class: 'btn primary', onclick: run }, 'Check'), h('span', { class: 'muted small' }, 'Ctrl+Enter')), out));
}

// --- Captures --------------------------------------------------------------------------------
async function capturesPage() {
  setNav('captures');
  const statusLine = h('p', { class: 'status-line' });
  const input = h('input', { type: 'file', accept: '.pcap,.pcapng,.cap', hidden: true });
  const drop = h('div', { class: 'drop' },
    h('strong', {}, 'Drop a pcap or pcapng here'),
    h('span', { class: 'muted' }, 'or ', h('button', { class: 'linkish', onclick: () => input.click() }, 'choose one'), '. The file is read in memory; nothing leaves this machine and nothing is sent to a device.'));
  const upload = async (file) => {
    if (!file) return;
    statusLine.className = 'status-line';
    statusLine.textContent = `Reading ${file.name}…`;
    try {
      const info = await api(`/api/captures?name=${encodeURIComponent(file.name)}`, { method: 'POST', body: file });
      pick(info.id);
      statusLine.textContent = `${info.name}: ${plural(info.frames, 'frame')} (${info.link}).`;
      await refreshCaptures();
      location.hash = '#/overview';
    } catch (e) {
      if (e instanceof Unauthorized) throw e;
      statusLine.className = 'status-line bad-text';
      statusLine.textContent = e.message;
    }
  };
  input.addEventListener('change', () => upload(input.files[0]));
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => { e.preventDefault(); drop.classList.remove('over'); upload(e.dataTransfer.files[0]); });

  const rows = state.captures.map((c) => {
    const skipped = Object.values(c.skipped || {}).reduce((a, b) => a + b, 0);
    return h('tr', {},
      td([h('a', { href: '#/overview', onclick: () => pick(c.id) }, c.name), h('div', { class: 'muted small' }, c.source)]),
      td(c.format ? `${c.format} · ${c.link}` : '–'),
      td(num(c.frames), 'num'),
      td(skipped ? h('span', { title: Object.entries(c.skipped).map(([k, n]) => `${k}: ${n}`).join(', ') }, num(skipped)) : '–', 'num'),
      td(c.live ? h('span', { class: 'ok-text' }, 'live') : c.error ? h('span', { class: 'warn-text', title: c.error }, 'stopped early') : h('span', { class: 'muted' }, 'read')),
      td(h('div', { class: 'actions' }, ['markdown', 'json', 'table'].map((f) => h('a', { class: 'btn small', href: withToken(`/api/captures/${c.id}/report?format=${f}`) }, f === 'table' ? 'text' : f)))));
  });
  show(head('Captures', 'Files this panel has read. Frames that are not TCP are counted and skipped. Reports carry the summary, the devices, the masters and every finding.'),
    table([{ label: 'Name' }, { label: 'Format' }, { label: 'Frames', num: true }, { label: 'Skipped', num: true }, { label: 'State' }, { label: 'Report' }], rows),
    h('section', {}, h('h2', {}, 'Add a capture'),
      state.meta && state.meta.uploads ? [drop, input, statusLine] : h('p', { class: 'muted' }, 'Uploads are turned off for this panel (-max-upload 0). Start it with the files instead.')));
}

// --- About -----------------------------------------------------------------------------------
async function aboutPage() {
  setNav('about');
  const m = state.meta || {};
  const all = await checks();
  show(head('About', `gearloft ${m.version || ''} · ${m.mode || ''} mode`),
    h('div', { class: 'prose' },
      h('p', {}, 'gearloft reads Modbus TCP out of packet captures. It puts each TCP stream back together, reads the MBAP header and the function codes of every request and response, pairs them by transaction identifier and keeps a map of the coils and registers each device was asked for and told. It never sends a packet and never connects to a device.'),
      h('h2', {}, 'The register map'),
      h('p', {}, 'Each square is one coil or register, in runs of consecutive addresses. A darker grey square was read more often, a lime one was written, and a red edge marks a point written against the policy or outside its range.'),
      h('h2', {}, 'Policy'),
      h('p', {}, 'A policy names the local networks, the hosts allowed to act as masters, which hosts may write which coils and holding registers of which device, the bounds of setpoints, whether restart and listen-only commands are part of normal work, the Modbus ports and how fast masters may write. ', h('code', {}, 'gearloft learn'), ' drafts one from a capture.'),
      h('h2', {}, 'What it checks'),
      h('table', { class: 'checks' }, h('tbody', {}, all.map((c) => h('tr', {}, h('th', {}, level(c.level)), h('td', {}, h('strong', {}, c.title), h('span', { class: 'code' }, c.code), c.policy ? h('span', { class: 'code' }, 'policy') : null, h('p', {}, c.why)))))),
      h('h2', {}, 'Privacy'),
      h('p', {}, 'A capture shows how a plant runs. gearloft keeps everything in this process and listens on loopback unless started with ', h('code', {}, '-listen-any'), ', which needs a token.')));
}

// --- token prompt -----------------------------------------------------------------------------
function askToken() {
  const input = h('input', { type: 'password', placeholder: 'token', 'aria-label': 'API token' });
  const form = h('form', { class: 'token-form', onsubmit: (e) => { e.preventDefault(); state.token = input.value; sessionStorage.setItem('gearloft.token', state.token); boot(); } },
    input, h('button', { class: 'btn primary', type: 'submit' }, 'Open'));
  show(head('Token needed', 'This panel was started with a token. Paste it to continue.'), form);
  input.focus();
}

// --- picker and navigation ---------------------------------------------------------------------
function pick(id) {
  state.cid = id;
  sessionStorage.setItem('gearloft.capture', id);
  renderPicker();
}

function renderPicker() {
  const sel = $('#capture-pick');
  sel.replaceChildren(...(state.captures.length
    ? state.captures.map((c) => h('option', { value: c.id, selected: c.id === state.cid }, `${c.name}${c.live ? ' · live' : ''}`))
    : [h('option', { value: '' }, 'no capture')]));
  setTile('captures', num(state.captures.length));
}

$('#capture-pick').addEventListener('change', (e) => { pick(e.target.value); route(); });

function setNav(name) {
  for (const a of document.querySelectorAll('.tiles a')) {
    if (a.dataset.page === name) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
}

let busy = false;
let again = false;

async function route(keep) {
  if (busy) { again = true; return; }
  busy = true;
  const [path, query] = (location.hash || '#/overview').split('?');
  const [, name, ...rest] = path.split('/');
  const arg = decodeURIComponent(rest.join('/'));
  const y = keep ? window.scrollY : 0;
  try {
    switch (name) {
      case 'devices': await devicesPage(keep ? '' : query); break;
      case 'device': await devicePage(arg); break;
      case 'masters': await mastersPage(); break;
      case 'master': await masterPage(arg); break;
      case 'connections': await connectionsPage(); break;
      case 'connection': await connectionPage(arg); break;
      case 'findings': await findingsPage(keep ? '' : query); break;
      case 'policy': await policyPage(); break;
      case 'captures': await capturesPage(); break;
      case 'about': await aboutPage(); break;
      default: await overviewPage();
    }
    if (keep) window.scrollTo(0, y);
  } catch (e) {
    if (e instanceof Unauthorized) askToken();
    else show(head('Something went wrong', e.message));
  } finally {
    busy = false;
    if (again) { again = false; route(true); }
  }
}

window.addEventListener('hashchange', () => { route(); page.focus({ preventScroll: true }); window.scrollTo(0, 0); });

async function refreshCaptures() {
  state.captures = await api('/api/captures');
  if (!current() && state.captures.length) state.cid = state.captures[0].id;
  renderPicker();
}

let lastRefresh = 0;
let pending = null;

function onCaptures(list) {
  const before = current();
  state.captures = list;
  if (!current() && list.length) state.cid = list[0].id;
  renderPicker();
  const now = current();
  if (!now || (before && before.version === now.version && before.id === now.id)) return;
  // Redraw at most every two seconds while a capture grows, and never
  // under someone typing.
  clearTimeout(pending);
  const wait = Math.max(0, 2000 - (Date.now() - lastRefresh));
  pending = setTimeout(() => {
    const name = (location.hash || '').split('/')[1];
    const active = document.activeElement;
    if (name === 'about' || name === 'policy' || (active && (active.tagName === 'INPUT' || active.tagName === 'TEXTAREA'))) return;
    lastRefresh = Date.now();
    route(true);
  }, wait);
}

function stream() {
  const conn = $('#conn');
  const es = new EventSource(withToken('/api/stream'));
  es.addEventListener('hello', (e) => { conn.className = 'conn on'; conn.title = 'connected'; onCaptures(JSON.parse(e.data)); });
  es.addEventListener('captures', (e) => onCaptures(JSON.parse(e.data)));
  es.onerror = () => { conn.className = 'conn off'; conn.title = 'reconnecting'; };
}

async function boot() {
  const params = new URLSearchParams(location.search);
  state.token = params.get('token') || sessionStorage.getItem('gearloft.token') || state.token;
  if (params.get('token')) {
    sessionStorage.setItem('gearloft.token', state.token);
    history.replaceState(null, '', location.pathname + location.hash);
  }
  try {
    state.meta = await api('/api/meta');
  } catch (e) {
    if (e instanceof Unauthorized) return askToken();
    show(head('Cannot reach gearloft', e.message));
    return;
  }
  state.captures = state.meta.captures;
  if (!current() && state.captures.length) state.cid = state.captures[0].id;
  renderPicker();
  stream();
  route();
}

boot();
