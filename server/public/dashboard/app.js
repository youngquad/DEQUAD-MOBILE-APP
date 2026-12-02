// DEQUAD staff dashboard. Vanilla JS, no dependencies.
// Security: all server data is inserted with textContent / SVG attributes, never innerHTML.

const KEY_STORE = 'dequad.staffKey';
const SVG_NS = 'http://www.w3.org/2000/svg';

const FACTOR_LABELS = {
  deadlines: 'Submitting closer to deadlines',
  peers: 'Less time with peers',
  support_access: 'Contacting many services',
  wellbeing: 'Lower wellbeing check-ins',
  study_time: 'Less study time',
};
const INTERVENTION_LABELS = {
  peer_mentor_match: 'Peer mentor match',
  study_skills_prompt: 'Study-skills prompt',
  service_signpost: 'Service signpost',
  self_reflection: 'Self-reflection',
  tutor_checkin: 'Tutor check-in',
};
const SERIES = [
  { key: 'elevated', label: 'Harder than usual', cls: 's2' },
  { key: 'emerging', label: 'Some changes', cls: 's1' },
];

const $ = (id) => document.getElementById(id);
const pct = (x, d = 1) => `${(x * 100).toFixed(d)}%`;

function el(tag, attrs = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') n.className = v;
    else if (v !== undefined && v !== null) n.setAttribute(k, v);
  }
  for (const c of children) n.append(c);
  return n;
}
function s(tag, attrs = {}, text) {
  const n = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) if (v !== undefined && v !== null) n.setAttribute(k, String(v));
  if (text !== undefined) n.textContent = text;
  return n;
}

// ---------------------------------------------------------------- API
const state = { key: sessionStorage.getItem(KEY_STORE), cohort: null, weeks: 12, window: 4, trend: null, selected: null, summary: null };

async function api(path) {
  const res = await fetch(path, { headers: { authorization: `Bearer ${state.key}` }, cache: 'no-store' });
  if (res.status === 401) {
    signOut('That key was not accepted.');
    throw new Error('unauthorised');
  }
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

// ---------------------------------------------------------------- auth
function signOut(message = '') {
  sessionStorage.removeItem(KEY_STORE);
  state.key = null;
  $('dash').hidden = true;
  $('signout').hidden = true;
  $('signin').hidden = false;
  $('signin-error').textContent = message;
  $('key').value = '';
  $('key').focus();
}

$('signin-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const key = $('key').value.trim();
  if (!key) return;
  state.key = key;
  try {
    await start();
    sessionStorage.setItem(KEY_STORE, key);
  } catch {
    // A 401 has already been reported by signOut(); anything else is a connection problem.
    if (!$('signin-error').textContent) $('signin-error').textContent = 'Could not reach the server. Try again.';
  }
});
$('signout').addEventListener('click', () => signOut());

// ---------------------------------------------------------------- load
async function start() {
  const { cohorts, minReports } = await api('/v1/cohorts');
  $('signin').hidden = true;
  $('dash').hidden = false;
  $('signout').hidden = false;
  $('min-reports').textContent = String(minReports);

  loadModel();
  const sel = $('cohort');
  sel.replaceChildren(...cohorts.map((c) => el('option', { value: c }, c)));
  if (cohorts.length === 0) {
    showEmpty('No cohort has reached the reporting threshold yet. Figures appear once enough students in a cohort have opted in.');
    return;
  }
  state.cohort = cohorts.includes(state.cohort) ? state.cohort : cohorts[0];
  sel.value = state.cohort;
  await loadTrend();
}

$('cohort').addEventListener('change', (e) => {
  state.cohort = e.target.value;
  state.selected = null; // a new cohort starts at its latest week
  loadTrend();
});
$('range').addEventListener('change', (e) => {
  state.weeks = Number(e.target.value);
  loadTrend();
});
$('window').addEventListener('change', (e) => {
  state.window = Number(e.target.value);
  loadTrend();
});

/** Human label for the period an estimate covers. */
const periodLabel = (week) => (state.window === 4 ? `4 weeks to ${week}` : week);

function showEmpty(msg) {
  $('empty').hidden = false;
  $('empty').textContent = msg;
  for (const id of ['tiles', 'trend-chart', 'factor-chart', 'intervention-chart']) $(id).replaceChildren();
}

async function loadTrend() {
  $('empty').hidden = true;
  state.trend = await api(`/v1/cohorts/${encodeURIComponent(state.cohort)}/trend?weeks=${state.weeks}&window=${state.window}`);
  const published = state.trend.weeks.filter((w) => w.published);
  if (published.length === 0) {
    showEmpty(`No week in this period has enough reports for ${state.cohort}.`);
    return;
  }
  const stillThere = published.find((w) => w.isoWeek === state.selected);
  await selectWeek((stillThere ?? published.at(-1)).isoWeek);
}

async function selectWeek(week) {
  state.selected = week;
  state.summary = await api(`/v1/cohorts/${encodeURIComponent(state.cohort)}/weeks/${encodeURIComponent(week)}/summary?window=${state.window}`);
  renderTiles();
  renderTrend();
  renderBars('factor', state.summary.primaryFactor, FACTOR_LABELS);
  renderBars('intervention', state.summary.intervention, INTERVENTION_LABELS);
  $('factor-sub').textContent = `Main area of change reported, ${periodLabel(week)}.`;
  $('intervention-sub').textContent = `What students’ apps suggested, ${periodLabel(week)}.`;
}

// ---------------------------------------------------------------- tiles
function renderTiles() {
  const sum = state.summary;
  const weeks = state.trend.weeks;
  const idx = weeks.findIndex((w) => w.isoWeek === state.selected);
  const prev = weeks.slice(0, idx).filter((w) => w.published).at(-1);

  const tile = (label, swatchCls, value, detail) =>
    el(
      'div',
      { class: 'tile' },
      el('div', { class: 'label' }, ...(swatchCls ? [el('span', { class: `swatch ${swatchCls}` })] : []), label),
      el('div', { class: 'value' }, value),
      el('div', { class: 'detail' }, detail),
    );

  // Only call something a change when it is bigger than the noise (approximate z-test from the two 95% ranges).
  // With a rolling window, compare against the estimate one full window earlier so the periods don't overlap.
  const back = weeks.slice(0, idx).filter((w) => w.published);
  const ref = state.window === 4 ? back.find((w) => w.isoWeek === weeks[idx - 4]?.isoWeek) : prev;
  const change = (key) => {
    if (!ref) return '';
    const cur = sum.riskBand[key];
    const se = (ci) => (ci[1] - ci[0]) / 3.92;
    const d = cur.share - ref[`${key}Share`];
    const z = d / Math.hypot(se(cur.ci95), se(ref[`${key}Ci95`]));
    const vs = state.window === 4 ? 'the previous 4 weeks' : ref.isoWeek;
    if (Math.abs(z) < 1.96) return ` · no clear change vs ${vs}`;
    return ` · ${d > 0 ? '▲' : '▼'} ${Math.abs(d * 100).toFixed(1)} pts vs ${vs}`;
  };

  $('tiles').replaceChildren(
    ...SERIES.map((sr) =>
      tile(
        `${sr.label} (${periodLabel(state.selected)})`,
        sr.cls,
        pct(sum.riskBand[sr.key].share),
        `95% range ${pct(sum.riskBand[sr.key].ci95[0])}–${pct(sum.riskBand[sr.key].ci95[1])}${change(sr.key)}`,
      ),
    ),
    tile(state.window === 4 ? 'Reports in period' : 'Reports this week', null, sum.reports.toLocaleString('en-GB'), `${state.cohort} · privacy ε = ${sum.epsilon}`),
  );
}

// ---------------------------------------------------------------- trend chart
function niceMax(v) {
  const steps = [0.05, 0.1, 0.15, 0.2, 0.25, 0.3, 0.4, 0.5, 0.6, 0.8, 1];
  return steps.find((x) => x >= v) ?? 1;
}

function renderTrend() {
  const weeks = state.trend.weeks;
  const W = 760, H = 280, m = { t: 16, r: 120, b: 34, l: 44 };
  const iw = W - m.l - m.r, ih = H - m.t - m.b;
  const pub = weeks.filter((w) => w.published);
  const yMax = niceMax(Math.max(0.05, ...pub.flatMap((w) => [w.elevatedCi95[1], w.emergingCi95[1]])) * 1.05);
  const step = iw / Math.max(1, weeks.length - 1);
  const x = (i) => m.l + (weeks.length === 1 ? iw / 2 : i * step);
  const y = (v) => m.t + ih - (v / yMax) * ih;

  const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': trendAriaLabel() });

  // Grid + y ticks
  const grid = s('g', { class: 'grid' });
  const ticks = 4;
  for (let i = 0; i <= ticks; i++) {
    const v = (yMax / ticks) * i;
    grid.append(s('line', { x1: m.l, x2: m.l + iw, y1: y(v), y2: y(v) }));
    svg.append(s('text', { class: 'tick', x: m.l - 8, y: y(v) + 4, 'text-anchor': 'end' }, pct(v, 0)));
  }
  svg.prepend(grid);
  svg.append(s('line', { class: 'axis', x1: m.l, x2: m.l + iw, y1: y(0), y2: y(0) }));

  // Unpublished-week columns + selected column
  const col = (cls, i) => {
    const x0 = Math.max(m.l, x(i) - step / 2);
    const x1 = Math.min(m.l + iw, x(i) + step / 2);
    return s('rect', { class: cls, x: x0, y: m.t, width: Math.max(0, x1 - x0), height: ih });
  };
  weeks.forEach((w, i) => {
    if (!w.published) {
      svg.append(col('gap-col', i));
      svg.append(s('text', { class: 'gap-mark', x: x(i), y: m.t + ih / 2, 'text-anchor': 'middle' }, '–'));
    }
    if (w.isoWeek === state.selected) {
      svg.append(col('sel-col', i));
    }
    // Label every other week if crowded
    if (weeks.length <= 13 || i % 2 === weeks.length % 2 || i === weeks.length - 1) {
      svg.append(
        s(
          'text',
          { class: `tick${w.isoWeek === state.selected ? ' sel' : ''}`, x: x(i), y: H - m.b + 18, 'text-anchor': 'middle' },
          w.isoWeek.slice(5),
        ),
      );
    }
  });

  // Series: CI band + line, broken at unpublished weeks
  for (const sr of SERIES) {
    const segments = [];
    let cur = [];
    weeks.forEach((w, i) => {
      if (w.published) cur.push(i);
      else if (cur.length) (segments.push(cur), (cur = []));
    });
    if (cur.length) segments.push(cur);

    for (const seg of segments) {
      const upper = seg.map((i) => `${x(i)},${y(weeks[i][`${sr.key}Ci95`][1])}`);
      const lower = seg.map((i) => `${x(i)},${y(weeks[i][`${sr.key}Ci95`][0])}`).reverse();
      if (seg.length > 1) {
        svg.append(s('polygon', { class: `band ${sr.cls}`, points: [...upper, ...lower].join(' ') }));
        svg.append(s('polyline', { class: `line ${sr.cls}`, points: seg.map((i) => `${x(i)},${y(weeks[i][`${sr.key}Share`])}`).join(' ') }));
      }
      for (const i of seg) svg.append(s('circle', { class: `dot ${sr.cls}`, cx: x(i), cy: y(weeks[i][`${sr.key}Share`]), r: 4 }));
    }
  }

  // Direct labels at the last published point (nudged apart if they collide)
  const lastIdx = weeks.map((w) => w.published).lastIndexOf(true);
  const labels = SERIES.map((sr) => ({ sr, y: y(weeks[lastIdx][`${sr.key}Share`]) })).sort((a, b) => a.y - b.y);
  for (let i = 1; i < labels.length; i++) if (labels[i].y - labels[i - 1].y < 14) labels[i].y = labels[i - 1].y + 14;
  for (const l of labels) {
    svg.append(
      s('text', { class: 'direct', x: x(lastIdx) + 10, y: l.y + 4 }, `${l.sr.label} ${pct(weeks[lastIdx][`${l.sr.key}Share`])}`),
    );
  }

  // Hover crosshair + click-to-select hit columns
  const cross = s('line', { class: 'crosshair', y1: m.t, y2: m.t + ih, x1: m.l, x2: m.l, visibility: 'hidden' });
  svg.append(cross);
  weeks.forEach((w, i) => {
    const hit = s('rect', { class: 'hit', x: x(i) - step / 2, y: m.t, width: step, height: ih + m.b, tabindex: w.published ? 0 : -1 });
    if (w.published) {
      hit.setAttribute('role', 'button');
      hit.setAttribute('aria-label', `Show breakdown for ${w.isoWeek}`);
    }
    const show = (ev) => {
      cross.setAttribute('x1', x(i));
      cross.setAttribute('x2', x(i));
      cross.setAttribute('visibility', 'visible');
      showTooltip(ev, trendTooltip(w));
    };
    const hide = () => {
      cross.setAttribute('visibility', 'hidden');
      hideTooltip();
    };
    hit.addEventListener('mousemove', show);
    hit.addEventListener('focus', (ev) => show(ev));
    hit.addEventListener('mouseleave', hide);
    hit.addEventListener('blur', hide);
    if (w.published) {
      hit.addEventListener('click', () => selectWeek(w.isoWeek));
      hit.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') (ev.preventDefault(), selectWeek(w.isoWeek));
      });
    }
    svg.append(hit);
  });

  $('trend-legend').replaceChildren(
    ...SERIES.map((sr) => el('span', {}, el('span', { class: `swatch ${sr.cls}` }), sr.label)),
    el('span', {}, '– = fewer reports than the threshold'),
  );
  $('trend-chart').replaceChildren(svg);

  // Table view
  const rows = weeks.map((w) =>
    el(
      'tr',
      {},
      el('td', {}, w.isoWeek),
      el('td', { class: 'num' }, w.published ? String(w.reports) : '–'),
      ...SERIES.map((sr) =>
        el('td', { class: 'num' }, w.published ? `${pct(w[`${sr.key}Share`])} (${pct(w[`${sr.key}Ci95`][0])}–${pct(w[`${sr.key}Ci95`][1])})` : 'not published'),
      ),
    ),
  );
  $('trend-table').replaceChildren(
    el(
      'table',
      {},
      el('caption', {}, `${state.cohort}: estimated share of students, with 95% range${state.window === 4 ? ' (4-week rolling)' : ''}`),
      el('thead', {}, el('tr', {}, el('th', {}, 'Week'), el('th', { class: 'num' }, 'Reports'), ...SERIES.map((sr) => el('th', { class: 'num' }, sr.label)))),
      el('tbody', {}, ...rows),
    ),
  );
}

function trendAriaLabel() {
  const last = state.trend.weeks.filter((w) => w.published).at(-1);
  return `Trend for ${state.cohort}. Latest published week ${last.isoWeek}: ${pct(last.elevatedShare)} harder than usual, ${pct(last.emergingShare)} some changes. Use the table view for all values.`;
}

function trendTooltip(w) {
  const box = el('div', {}, el('div', { class: 'tt-title' }, periodLabel(w.isoWeek)));
  if (!w.published) {
    box.append(el('div', {}, 'Not published: too few reports to protect privacy.'));
    return box;
  }
  for (const sr of SERIES) {
    box.append(
      el(
        'div',
        { class: 'tt-row' },
        el('span', { class: `swatch ${sr.cls}` }),
        sr.label,
        el('span', { class: 'v' }, `${pct(w[`${sr.key}Share`])} (${pct(w[`${sr.key}Ci95`][0], 0)}–${pct(w[`${sr.key}Ci95`][1], 0)})`),
      ),
    );
  }
  box.append(el('div', { class: 'tt-row' }, 'Reports', el('span', { class: 'v' }, String(w.reports))));
  box.append(el('div', {}, w.isoWeek === state.selected ? 'Selected' : 'Click to see breakdown'));
  return box;
}

// ---------------------------------------------------------------- bar charts
function barPath(x0, yTop, w, h, r = 4) {
  const rr = Math.min(r, w, h / 2);
  const x1 = x0 + w;
  // Square at the baseline (left), rounded at the data end (right).
  return `M${x0},${yTop} H${x1 - rr} Q${x1},${yTop} ${x1},${yTop + rr} V${yTop + h - rr} Q${x1},${yTop + h} ${x1 - rr},${yTop + h} H${x0} Z`;
}

function renderBars(kind, estimates, labels) {
  const keys = Object.keys(labels);
  const even = 1 / keys.length;
  const W = 520, rowH = 34, barH = 14, m = { t: 22, r: 56, b: 8, l: 200 };
  const H = m.t + keys.length * rowH + m.b;
  const iw = W - m.l - m.r;
  const xMax = niceMax(Math.max(even * 1.2, ...keys.map((k) => estimates[k].ci95[1])));
  const x = (v) => m.l + (v / xMax) * iw;

  const svg = s('svg', {
    viewBox: `0 0 ${W} ${H}`,
    role: 'img',
    'aria-label': `${kind === 'factor' ? 'Main area of change' : 'Suggestions offered'} in ${state.selected}. ${keys
      .map((k) => `${labels[k]} ${pct(estimates[k].share, 0)}`)
      .join(', ')}.`,
  });
  svg.append(s('line', { class: 'axis', x1: m.l, x2: m.l, y1: m.t - 6, y2: H - m.b }));

  keys.forEach((k, i) => {
    const e = estimates[k];
    const cy = m.t + i * rowH + rowH / 2;
    const yTop = cy - barH / 2;
    svg.append(s('text', { class: 'cat-label', x: m.l - 10, y: cy + 4, 'text-anchor': 'end' }, labels[k]));
    const w = Math.max(0, x(e.share) - m.l);
    if (w > 0) svg.append(s('path', { class: 'bar s1', d: barPath(m.l, yTop, w, barH) }));
    // CI whisker
    svg.append(s('line', { class: 'whisker', x1: x(e.ci95[0]), x2: x(e.ci95[1]), y1: cy, y2: cy }));
    for (const v of e.ci95) svg.append(s('line', { class: 'whisker', x1: x(v), x2: x(v), y1: cy - 5, y2: cy + 5 }));
    svg.append(s('text', { class: 'bar-label', x: Math.max(x(e.ci95[1]), x(e.share)) + 6, y: cy + 4 }, pct(e.share, 0)));

    const hit = s('rect', { class: 'hit', x: 0, y: cy - rowH / 2, width: W, height: rowH, tabindex: 0 });
    const tip = () =>
      el(
        'div',
        {},
        el('div', { class: 'tt-title' }, labels[k]),
        el('div', { class: 'tt-row' }, 'Estimated share', el('span', { class: 'v' }, pct(e.share))),
        el('div', { class: 'tt-row' }, '95% range', el('span', { class: 'v' }, `${pct(e.ci95[0])}–${pct(e.ci95[1])}`)),
        el('div', { class: 'tt-row' }, 'Even split', el('span', { class: 'v' }, pct(even, 0))),
      );
    hit.addEventListener('mousemove', (ev) => showTooltip(ev, tip()));
    hit.addEventListener('focus', (ev) => showTooltip(ev, tip()));
    hit.addEventListener('mouseleave', hideTooltip);
    hit.addEventListener('blur', hideTooltip);
    svg.append(hit);
  });

  // Even-split reference
  svg.append(s('line', { class: 'ref', x1: x(even), x2: x(even), y1: m.t - 8, y2: H - m.b }));
  svg.append(s('text', { class: 'ref-label', x: x(even), y: m.t - 12, 'text-anchor': 'middle' }, `even split ${pct(even, 0)}`));

  $(`${kind}-chart`).replaceChildren(svg);
  $(`${kind}-table`).replaceChildren(
    el(
      'table',
      {},
      el('caption', {}, `${state.cohort}, ${periodLabel(state.selected)}`),
      el('thead', {}, el('tr', {}, el('th', {}, 'Category'), el('th', { class: 'num' }, 'Estimated share'), el('th', { class: 'num' }, '95% range'))),
      el(
        'tbody',
        {},
        ...keys.map((k) =>
          el(
            'tr',
            {},
            el('td', {}, labels[k]),
            el('td', { class: 'num' }, pct(estimates[k].share)),
            el('td', { class: 'num' }, `${pct(estimates[k].ci95[0])}–${pct(estimates[k].ci95[1])}`),
          ),
        ),
      ),
    ),
  );
}

// ---------------------------------------------------------------- shared model panel
const WEIGHT_LABELS = [
  'Baseline (intercept)',
  'Submission timing',
  'Time with peers',
  'Contacting many services',
  'Wellbeing check-ins',
  'Study time',
  'Changes lasting > 1 week',
];

const PHASE_LABELS = {
  advertise: 'Phones joining',
  share: 'Exchanging keys',
  masked: 'Collecting masked updates',
  consistency: 'Phones confirming who is left',
  unmask: 'Unmasking the total',
};

function secureRoundTile(agg, candidate, tile, progressBar) {
  const cur = agg.current;
  if (!cur) {
    return tile('Secure round', '—', candidate ? 'paused until the candidate is reviewed' : 'opens when a phone next checks in');
  }
  // Progress within the phase: how many of the phones expected at this step have done it.
  const [done, of] = {
    advertise: [cur.joined, agg.maxClients],
    share: [cur.sharedKeys, cur.joined],
    masked: [cur.sentUpdates, cur.sharedKeys],
    consistency: [cur.confirmed, cur.sentUpdates],
    unmask: [cur.helpedUnmask, agg.signed ? cur.confirmed : cur.sentUpdates],
  }[cur.phase];
  const mins = Math.ceil(cur.secondsLeft / 60);
  return tile(
    `Secure round: ${PHASE_LABELS[cur.phase] ?? cur.phase}`,
    `${done} / ${of}`,
    cur.phase === 'advertise'
      ? `needs at least ${agg.minClients}; closes in about ${mins} min`
      : `needs at least ${cur.threshold}; this step closes in about ${mins} min`,
    progressBar(done, of),
  );
}

function renderSecureRounds(agg) {
  const box = $('secure-rounds');
  box.hidden = !agg || agg.mode !== 'secure' || agg.recent.length === 0;
  if (box.hidden) return;
  $('secure-rounds-table').replaceChildren(
    el(
      'table',
      {},
      el('caption', {}, `Phones taking part at each step. A round needs more than ${agg.signed ? 'two-thirds' : 'half'} of the phones that joined to stay to the end.`),
      el(
        'thead',
        {},
        el('tr', {}, el('th', {}, 'Outcome'), el('th', { class: 'num' }, 'Joined'), el('th', { class: 'num' }, 'Shared keys'), el('th', { class: 'num' }, 'Sent updates'), el('th', { class: 'num' }, 'Helped unmask'), el('th', {}, 'Note')),
      ),
      el(
        'tbody',
        {},
        ...agg.recent.map((r) =>
          el(
            'tr',
            {},
            el('td', {}, r.outcome === 'done' ? (r.resultVersion ? `Built v${r.resultVersion}` : 'Completed') : 'Cancelled'),
            el('td', { class: 'num' }, String(r.joined ?? 0)),
            el('td', { class: 'num' }, String(r.sharedKeys ?? 0)),
            el('td', { class: 'num' }, String(r.sentUpdates ?? 0)),
            el('td', { class: 'num' }, String(r.helpedUnmask ?? 0)),
            el('td', {}, r.note ?? ''),
          ),
        ),
      ),
    ),
  );
}

async function loadModel() {
  let m;
  try {
    m = await api('/v1/model/status');
  } catch {
    return;
  }
  const progressBar = (value, max) => {
    const bar = el('div', { class: 'progress', role: 'progressbar', 'aria-valuemin': '0', 'aria-valuemax': String(max), 'aria-valuenow': String(value) }, el('span'));
    bar.firstChild.style.width = `${Math.min(100, (value / max) * 100)}%`;
    return bar;
  };
  const tile = (label, value, detail, extra) =>
    el('div', { class: 'tile' }, el('div', { class: 'label' }, label), el('div', { class: 'value' }, value), el('div', { class: 'detail' }, detail), ...(extra ? [extra] : []));
  const agg = m.aggregation;
  const secure = agg?.mode === 'secure';
  $('model-tiles').replaceChildren(
    tile('Version on phones', `v${m.active.version}`, m.active.parentVersion ? `released from ${m.active.clients} updates` : 'initial hand-set weights'),
    secure ? secureRoundTile(agg, m.candidate, tile, progressBar) : tile(
      'Updates towards next round',
      `${m.pendingUpdates} / ${m.roundSize}`,
      m.candidate ? 'paused until the candidate is reviewed' : 'a candidate is built automatically when full',
      progressBar(m.pendingUpdates, m.roundSize),
    ),
    tile(
      'Privacy per update',
      `ε = ${m.privacy.epsilonPerUpdate}`,
      `δ = ${m.privacy.delta}, noise ×${m.privacy.noiseMultiplier}; each phone stops at ε ${m.privacy.budget.epsilon} per ${m.privacy.budget.windowDays} days`,
    ),
    tile(
      'How updates are combined',
      secure ? 'Secure sum' : 'Robust mean',
      secure
        ? agg.signed
          ? `signed, anonymous: phones check each other’s one-time credentials, so this server can’t fake participants or link a phone’s rounds${agg.slotsPerDay ? ` (${agg.slotsUsedToday} of ${agg.slotsPerDay} rounds used today)` : ''}`
          : 'secure aggregation: the server only sees each round’s total, never one phone’s update'
        : 'the server sees each noised update and trims outliers',
    ),
  );
  if (m.transparency) {
    const t = m.transparency;
    $('model-tiles').append(
      tile(
        'Public transparency log',
        `${t.size} entries`,
        t.problems.length
          ? `⚠ ${t.problems.join('; ')}`
          : `latest cosigned by ${t.cosignatures} of ${t.witnesses} independent witnesses; every model and round key appears once`,
      ),
    );
  }
  renderSecureRounds(agg);

  const c = m.candidate;
  $('candidate').hidden = !c;
  $('candidate-secure-note').hidden = !(c && (c.note ?? '').startsWith('Secure aggregation'));
  if (c) {
    $('candidate-meta').textContent = `v${c.version}, built from ${c.clients} updates to v${c.parentVersion}. Total change (step size): ${c.stepNorm.toFixed(3)}.`;
    $('candidate-table').replaceChildren(
      el(
        'table',
        {},
        el('caption', {}, 'How much each signal counts towards a flag'),
        el('thead', {}, el('tr', {}, el('th', {}, 'Signal'), el('th', { class: 'num' }, `Now (v${m.active.version})`), el('th', { class: 'num' }, `Candidate (v${c.version})`), el('th', { class: 'num' }, 'Change'))),
        el(
          'tbody',
          {},
          ...c.weights.map((w, i) => {
            const d = w - m.active.weights[i];
            return el(
              'tr',
              {},
              el('td', {}, WEIGHT_LABELS[i] ?? `Weight ${i}`),
              el('td', { class: 'num' }, m.active.weights[i].toFixed(3)),
              el('td', { class: 'num' }, w.toFixed(3)),
              el('td', { class: `num ${Math.abs(d) < 0.0005 ? '' : d > 0 ? 'up' : 'down'}` }, Math.abs(d).toFixed(3)),
            );
          }),
        ),
      ),
    );
    renderFairness(m.fairness, m.active.version, c.version);
    $('promote').disabled = !m.promotionEnabled;
    $('reject').disabled = !m.promotionEnabled;
    $('decision-msg').textContent = m.promotionEnabled ? '' : 'Approval is disabled on this server (no admin keys configured).';
    $('promote').onclick = () => decide(c.version, 'promote');
    $('reject').onclick = () => decide(c.version, 'reject');
  }

  $('model-history').replaceChildren(
    el(
      'table',
      {},
      el('thead', {}, el('tr', {}, el('th', {}, 'Version'), el('th', {}, 'Status'), el('th', { class: 'num' }, 'Updates'), el('th', {}, 'Created'), el('th', {}, 'Note'))),
      el(
        'tbody',
        {},
        ...m.history.map((h) =>
          el('tr', {}, el('td', {}, `v${h.version}`), el('td', {}, h.status), el('td', { class: 'num' }, h.clients == null ? '–' : String(h.clients)), el('td', {}, h.createdOn), el('td', {}, h.note ?? '')),
        ),
      ),
    ),
  );
  $('model-privacy').textContent = m.privacy.note;
}

const GROUP_LABELS = {
  all_students: 'All students',
  commuter: 'Commuters',
  partTimeOrCarer: 'Part-time or carers',
  neurodivergent: 'Neurodivergent',
  firstGeneration: 'First in family at university',
};
const FAIR_STATUS = {
  ok: ['fair-ok', 'Within limits'],
  over_flagged: ['fair-bad', 'Flags more students who were fine'],
  under_served: ['fair-bad', 'Misses more students who struggled'],
  insufficient_data: ['fair-na', 'Not enough data yet'],
};

function renderFairness(f, activeVersion, candVersion) {
  const box = $('fairness-table');
  const report = f?.report;
  if (!report) {
    box.replaceChildren(
      el('p', { class: 'muted small-note' }, f?.auditing ? 'Waiting for the first audit round to finish.' : 'No audit was run for this candidate (audits need secure aggregation).'),
    );
    return;
  }
  const pct = (r) => (r.value == null ? '–' : `${Math.round(r.value * 100)}%`);
  const rate = (now, cand) =>
    el(
      'td',
      { class: 'num' },
      `${pct(now)} → ${pct(cand)}`,
      ...(cand.ci95 ? [el('div', { class: 'ci' }, `95% range ${Math.round(cand.ci95[0] * 100)}–${Math.round(cand.ci95[1] * 100)}%`)] : []),
    );
  box.replaceChildren(
    el(
      'p',
      { class: 'small-note' },
      el('span', { class: report.passed ? 'fair-ok' : 'fair-bad' }, report.passed ? 'Passed' : 'Needs attention'),
      ` · ${report.rounds} of ${report.roundsPlanned} audit rounds, ${report.phones} phones. Counts carry privacy noise of about ±${Math.round(report.noiseStd)} weeks, included in the ranges.`,
    ),
    el(
      'table',
      {},
      el('caption', {}, `Per group: how often each model flags students who were fine, and catches those who were struggling (v${activeVersion} → v${candVersion})`),
      el(
        'thead',
        {},
        el('tr', {}, el('th', {}, 'Group'), el('th', { class: 'num' }, 'Weeks'), el('th', { class: 'num' }, 'Flagged but fine'), el('th', { class: 'num' }, 'Struggling and caught'), el('th', {}, 'Result')),
      ),
      el(
        'tbody',
        {},
        ...report.groups.map((g) => {
          const [cls, label] = FAIR_STATUS[g.status];
          return el(
            'tr',
            {},
            el('td', {}, GROUP_LABELS[g.group] ?? g.group),
            el('td', { class: 'num' }, String(g.weeks)),
            rate(g.active.fpr, g.candidate.fpr),
            rate(g.active.tpr, g.candidate.tpr),
            el('td', { class: cls }, label),
          );
        }),
      ),
    ),
  );
}

async function decide(version, action, acknowledge = false) {
  const verb = action === 'promote' ? 'Release' : 'Reject';
  if (!acknowledge && !window.confirm(`${verb} model v${version}? ${action === 'promote' ? 'Phones will start using it at their next sync.' : ''}`)) return;
  // Not via api(): a staff key gets 401 here, which must not sign the user out.
  const res = await fetch(`/v1/model/candidates/${version}/${action}${acknowledge ? '?acknowledge=fairness' : ''}`, {
    method: 'POST',
    headers: { authorization: `Bearer ${state.key}` },
  });
  if (res.status === 409 && action === 'promote' && !acknowledge) {
    if (window.confirm('This candidate did not pass its fairness audit. Release it anyway?')) return decide(version, action, true);
    return;
  }
  if (res.ok) {
    $('decision-msg').textContent = '';
    await loadModel();
  } else {
    $('decision-msg').textContent =
      res.status === 401 ? 'Your key can view the model but not approve it. An admin key is needed.' : `Could not ${action} (HTTP ${res.status}).`;
  }
}

// ---------------------------------------------------------------- tooltip & table toggles
function showTooltip(ev, content) {
  const tt = $('tooltip');
  tt.replaceChildren(content);
  tt.hidden = false;
  const r = ev.target.getBoundingClientRect();
  const px = ev.clientX ?? r.left + r.width / 2;
  const py = ev.clientY ?? r.top;
  const w = tt.offsetWidth, h = tt.offsetHeight;
  const left = px + 14 + w > window.innerWidth ? px - w - 14 : px + 14;
  const top = Math.max(8, Math.min(window.innerHeight - h - 8, py - h / 2));
  tt.style.left = `${left}px`; // CSSOM writes are allowed under the CSP; style attributes are not.
  tt.style.top = `${top}px`;
}
function hideTooltip() {
  $('tooltip').hidden = true;
}

for (const btn of document.querySelectorAll('[data-toggle]')) {
  btn.addEventListener('click', () => {
    const k = btn.dataset.toggle;
    const table = $(`${k}-table`);
    const chart = $(`${k}-chart`);
    const showTable = table.hidden;
    table.hidden = !showTable;
    chart.hidden = showTable;
    if (k === 'trend') $('trend-legend').hidden = showTable;
    btn.textContent = showTable ? 'Show chart' : 'Show table';
  });
}

// ---------------------------------------------------------------- boot
if (state.key) start().catch(() => {});
else signOut();
