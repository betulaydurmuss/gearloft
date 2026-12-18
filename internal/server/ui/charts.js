// gearloft charts: plain SVG, coloured by class so the page needs no
// inline styles.
const NS = 'http://www.w3.org/2000/svg';

function s(tag, attrs, ...kids) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.setAttribute('class', v);
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, String(v));
  }
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return el;
}

const title = (t) => s('title', {}, t);

// heat maps a count to one of five shades against the largest count.
function heat(n, top) {
  if (!n) return 0;
  return Math.min(4, 1 + Math.floor((3 * Math.log(n + 1)) / Math.log(top + 1)));
}

// regMap draws the points of one table as a grid of squares, one per
// address, in runs of consecutive addresses. Darker is more traffic; a
// lime square was written; a red edge marks a flagged point.
export function regMap(cells, onPick) {
  const cols = 32;
  const size = 18;
  const gap = 3;
  // Lay the addresses out in runs, leaving a gap row marker between runs.
  const rows = [];
  let row = null;
  let last = -10;
  for (const c of cells) {
    if (!row || row.items.length === cols || c.addr !== last + 1) {
      row = { start: c.addr, items: [], gapBefore: rows.length > 0 && c.addr !== last + 1 };
      rows.push(row);
    }
    row.items.push(c);
    last = c.addr;
  }
  const top = Math.max(1, ...cells.map((c) => c.reads + c.writes));
  const labelW = 56;
  const w = labelW + cols * (size + gap);
  let y = 0;
  const kids = [];
  for (const r of rows) {
    if (r.gapBefore) y += 8;
    kids.push(s('text', { x: labelW - 8, y: y + size - 5, class: 'rm-label', 'text-anchor': 'end' }, String(r.start)));
    r.items.forEach((c, i) => {
      const cls = ['rm', c.writes ? `w${heat(c.writes + c.reads, top)}` : `h${heat(c.reads, top)}`, c.flag ? 'flag' : ''].join(' ');
      const val = c.value >= 0 ? c.value : '?';
      kids.push(s('rect', {
        x: labelW + i * (size + gap), y, width: size, height: size, rx: 3, class: cls, tabindex: onPick ? 0 : null,
        onclick: onPick ? () => onPick(c) : null,
        onkeydown: onPick ? (e) => { if (e.key === 'Enter') onPick(c); } : null,
      }, title(`${c.table} ${c.addr}: value ${val}, ${c.reads} reads, ${c.writes} writes${c.flag ? ` · ${c.flag}` : ''}`)));
    });
    y += size + gap;
  }
  return s('svg', { viewBox: `0 0 ${w} ${Math.max(y, size)}`, class: 'regmap', role: 'img', 'aria-label': 'Register map' }, kids);
}

// links draws masters on the left and servers on the right with a line
// for each pair that talked, as thick as the requests between them.
export function links(masters, servers, edges, hrefM, hrefS) {
  const rowH = 34;
  const n = Math.max(masters.length, servers.length, 1);
  const hgt = n * rowH + 10;
  const w = 900;
  const lx = 180;
  const rx = w - 220;
  const ym = new Map(masters.map((m, i) => [m.key, 20 + i * rowH + ((n - masters.length) * rowH) / 2]));
  const ys = new Map(servers.map((d, i) => [d.key, 20 + i * rowH + ((n - servers.length) * rowH) / 2]));
  const top = Math.max(1, ...edges.map((e) => e.count));
  const paths = edges.map((e) => {
    const y1 = ym.get(e.from);
    const y2 = ys.get(e.to);
    const mid = (lx + rx) / 2;
    const width = 1 + (6 * Math.log(e.count + 1)) / Math.log(top + 1);
    return s('path', { d: `M${lx} ${y1} C${mid} ${y1} ${mid} ${y2} ${rx} ${y2}`, class: `edge ${e.level || ''} ${e.writes ? 'writes' : ''}`, 'stroke-width': width.toFixed(1) },
      title(`${e.from} → ${e.to}: ${e.count} requests, ${e.writes} writes`));
  });
  const node = (x, y, label, sub, level, href, right) => s('a', { href },
    s('circle', { cx: x, cy: y, r: 6, class: `node ${level || ''}` }),
    s('text', { x: right ? x + 14 : x - 14, y: y + 4, 'text-anchor': right ? 'start' : 'end', class: 'node-label' }, label),
    sub ? s('text', { x: right ? x + 14 : x - 14, y: y + 16, 'text-anchor': right ? 'start' : 'end', class: 'node-sub' }, sub) : null);
  return s('svg', { viewBox: `0 0 ${w} ${hgt}`, class: 'links', role: 'img', 'aria-label': 'Masters and the servers they talk to' },
    paths,
    masters.map((m) => node(lx, ym.get(m.key), m.key, m.sub, m.level, hrefM(m.key), false)),
    servers.map((d) => node(rx, ys.get(d.key), d.key, d.sub, d.level, hrefS(d.key), true)));
}

// timeline draws writes as ticks along the capture, one lane per master.
export function timeline(writes, start, end) {
  const lanes = [...new Set(writes.map((x) => x.master))].sort();
  const t0 = Date.parse(start);
  const span = Math.max(1, Date.parse(end) - t0);
  const w = 1000;
  const lx = 120;
  const laneH = 26;
  const hgt = lanes.length * laneH + 22;
  const kids = [];
  lanes.forEach((m, i) => {
    const y = i * laneH + 14;
    kids.push(s('line', { x1: lx, x2: w - 10, y1: y, y2: y, class: 'lane' }));
    kids.push(s('text', { x: lx - 10, y: y + 4, 'text-anchor': 'end', class: 'lane-label' }, m));
  });
  for (const x of writes) {
    const i = lanes.indexOf(x.master);
    const px = lx + ((Date.parse(x.at) - t0) / span) * (w - lx - 10);
    const cls = x.flag ? 'tick bad' : x.refused ? 'tick refused' : 'tick';
    kids.push(s('rect', { x: (px - 2).toFixed(1), y: i * laneH + 5, width: 4, height: 18, rx: 1, class: cls },
      title(`${new Date(x.at).toISOString().slice(11, 19)} ${x.master}: ${x.table} ${x.addr} = ${x.values.join(' ')}${x.flag ? ` · ${x.flag}` : ''}${x.refused ? ` · refused: ${x.refused}` : ''}`)));
  }
  kids.push(s('text', { x: lx, y: hgt - 2, class: 'axis' }, new Date(t0).toISOString().slice(11, 19)));
  kids.push(s('text', { x: w - 10, y: hgt - 2, class: 'axis', 'text-anchor': 'end' }, new Date(t0 + span).toISOString().slice(11, 19)));
  return s('svg', { viewBox: `0 0 ${w} ${hgt}`, class: 'timeline', role: 'img', 'aria-label': 'Writes over time' }, kids);
}

// columns draws requests a bucket, with writes and exceptions in front.
export function columns(a) {
  const n = a.requests.length;
  const w = 1000;
  const hgt = 120;
  if (!n) return s('svg', { viewBox: `0 0 ${w} ${hgt}`, class: 'columns' });
  const top = Math.max(1, ...a.requests);
  const bw = w / n;
  const bar = (list, cls) => list.map((v, i) => (v ? s('rect', {
    x: (i * bw).toFixed(2), y: (hgt - 14 - (v / top) * (hgt - 20)).toFixed(1), width: Math.max(0.8, bw - 0.6).toFixed(2), height: ((v / top) * (hgt - 20)).toFixed(1), class: cls,
  }) : null));
  const t0 = Date.parse(a.start);
  return s('svg', { viewBox: `0 0 ${w} ${hgt}`, class: 'columns', role: 'img', 'aria-label': 'Requests over time' },
    bar(a.requests, 'c-req'), bar(a.writes || [], 'c-wr'), bar(a.exceptions || [], 'c-ex'),
    s('text', { x: 0, y: hgt - 2, class: 'axis' }, new Date(t0).toISOString().slice(11, 19)),
    s('text', { x: w, y: hgt - 2, class: 'axis', 'text-anchor': 'end' }, new Date(t0 + n * a.step * 1000).toISOString().slice(11, 19)),
    s('text', { x: w, y: 10, class: 'axis', 'text-anchor': 'end' }, `${top} a ${a.step === 1 ? 'second' : `${a.step} s`}`));
}

// split draws one horizontal bar of parts, such as reads and writes.
export function split(parts) {
  const total = parts.reduce((t, p) => t + p.n, 0) || 1;
  let x = 0;
  return s('svg', { viewBox: '0 0 100 6', class: 'split', preserveAspectRatio: 'none', role: 'img', 'aria-label': parts.map((p) => `${p.n} ${p.label}`).join(', ') },
    parts.map((p) => {
      const wd = (p.n / total) * 100;
      const r = s('rect', { x: x.toFixed(2), y: 0, width: wd.toFixed(2), height: 6, class: p.cls }, title(`${p.n} ${p.label}`));
      x += wd;
      return r;
    }));
}
