const P = globalThis.PIIShield;
const $ = (id) => document.getElementById(id);

async function loadSettings() {
  const { settings } = await chrome.storage.local.get('settings');
  return {
    ...P.DEFAULT_SETTINGS, ...(settings || {}),
    detectors: { ...P.DEFAULT_SETTINGS.detectors, ...((settings && settings.detectors) || {}) },
  };
}

const parseNames = (text) => [...new Set(text.split(/\r?\n/).map((s) => s.trim()).filter((s) => s.length >= 2))];

function render(s) {
  for (const k of ['enabled', 'blockOnEnter', 'rehydrate']) $(k).checked = !!s[k];
  $('firmName').value = s.firmName || '';
  $('clientNames').value = (s.clientNames || []).join('\n');
  const box = $('detectors');
  box.innerHTML = '';
  for (const [type, info] of Object.entries(P.TYPES)) {
    const l = document.createElement('label');
    l.className = 'row';
    l.innerHTML = `<input type="checkbox" data-type="${type}"> <span></span>`;
    l.querySelector('span').textContent = info.label;
    l.querySelector('input').checked = s.detectors[type] !== false;
    box.appendChild(l);
  }
  updateNameCount();
}

function collect() {
  const detectors = {};
  document.querySelectorAll('#detectors input').forEach((i) => { detectors[i.dataset.type] = i.checked; });
  return {
    enabled: $('enabled').checked,
    blockOnEnter: $('blockOnEnter').checked,
    rehydrate: $('rehydrate').checked,
    firmName: $('firmName').value.trim(),
    clientNames: parseNames($('clientNames').value),
    detectors,
  };
}

function updateNameCount() {
  const n = parseNames($('clientNames').value).length;
  $('nameCount').textContent = `${n} name${n === 1 ? '' : 's'}`;
}

$('save').addEventListener('click', async () => {
  await chrome.storage.local.set({ settings: collect() });
  $('savedMsg').textContent = 'Saved ✓';
  setTimeout(() => { $('savedMsg').textContent = ''; }, 2000);
  runTry();
});

$('clientNames').addEventListener('input', () => { updateNameCount(); runTry(); });
$('importBtn').addEventListener('click', () => $('csv').click());
$('csv').addEventListener('change', async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const rows = (await file.text()).split(/\r?\n/);
  const names = rows.map((r) => {
    const m = r.match(/^\s*"((?:[^"]|"")*)"|^([^,]*)/);
    return (m[1] !== undefined ? m[1].replace(/""/g, '"') : m[2]).trim();
  }).filter((n) => n && !/^(name|client|client name)$/i.test(n));
  const merged = parseNames($('clientNames').value + '\n' + names.join('\n'));
  $('clientNames').value = merged.join('\n');
  updateNameCount();
  e.target.value = '';
});

function runTry() {
  const s = collect();
  const out = P.redact($('tryIn').value, P.createVault(), { detectors: s.detectors, clientNames: s.clientNames });
  $('tryOut').textContent = out.text || '';
}
$('tryIn').addEventListener('input', runTry);

// ------------------------------------------------------------ activity log
async function renderLog() {
  const { audit = [] } = await chrome.storage.local.get('audit');
  const now = new Date();
  const monthStart = new Date(now.getFullYear(), now.getMonth(), 1).getTime();
  const sum = (entries) => entries.reduce((a, e) => a + Object.values(e.counts).reduce((x, y) => x + y, 0), 0);
  const month = audit.filter((e) => e.ts >= monthStart);
  const blocked = month.filter((e) => e.source === 'blocked-send').length;
  $('stats').innerHTML = '';
  for (const [n, label] of [[sum(month.filter((e) => e.source !== 'blocked-send')), 'items redacted this month'],
    [blocked, 'sends blocked this month'], [sum(audit.filter((e) => e.source !== 'blocked-send')), 'items redacted all time']]) {
    const d = document.createElement('div');
    d.className = 'stat';
    d.innerHTML = `<b>${n.toLocaleString()}</b><span>${label}</span>`;
    $('stats').appendChild(d);
  }
  const byType = {};
  for (const e of month) if (e.source !== 'blocked-send') for (const [t, n] of Object.entries(e.counts)) byType[t] = (byType[t] || 0) + n;
  const rows = Object.entries(byType).sort((a, b) => b[1] - a[1]);
  $('byType').innerHTML = rows.length
    ? '<tr><th>Data type (this month)</th><th class="num">Redacted</th></tr>' +
      rows.map(([t, n]) => `<tr><td>${P.TYPES[t] ? P.TYPES[t].label : t}</td><td class="num">${n}</td></tr>`).join('')
    : '<tr><td class="muted">No activity yet this month.</td></tr>';
}

$('exportCsv').addEventListener('click', async () => {
  const { audit = [] } = await chrome.storage.local.get('audit');
  const types = Object.keys(P.TYPES);
  const lines = [['timestamp', 'site', 'event', ...types].join(',')];
  for (const e of audit) lines.push([new Date(e.ts).toISOString(), e.site, e.source, ...types.map((t) => e.counts[t] || 0)].join(','));
  const url = URL.createObjectURL(new Blob([lines.join('\n')], { type: 'text/csv' }));
  const a = Object.assign(document.createElement('a'), { href: url, download: `pii-shield-log-${new Date().toISOString().slice(0, 10)}.csv` });
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

$('clearLog').addEventListener('click', async () => {
  if (!confirm('Delete the whole activity log? Export it first if you need it for your records.')) return;
  await chrome.storage.local.set({ audit: [] });
  renderLog();
});

$('report').addEventListener('click', () => chrome.tabs.create({ url: chrome.runtime.getURL('report.html') }));

chrome.storage.onChanged.addListener((c, area) => { if (area === 'local' && c.audit) renderLog(); });

loadSettings().then((s) => { render(s); runTry(); });
renderLog();
