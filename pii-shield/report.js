(async () => {
  const P = globalThis.PIIShield;
  const $ = (id) => document.getElementById(id);
  const { settings = {}, audit = [] } = await chrome.storage.local.get(['settings', 'audit']);

  $('firm').textContent = settings.firmName || 'Firm name not set';
  $('gen').textContent = new Date().toLocaleString();
  $('ver').textContent = chrome.runtime.getManifest().version;

  // Months that have activity, plus the current month.
  const key = (ts) => { const d = new Date(ts); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`; };
  const months = [...new Set([key(Date.now()), ...audit.map((e) => key(e.ts))])].sort().reverse();
  for (const m of months) {
    const [y, mo] = m.split('-').map(Number);
    $('month').add(new Option(new Date(y, mo - 1, 1).toLocaleString(undefined, { month: 'long', year: 'numeric' }), m));
  }

  const total = (counts) => Object.values(counts).reduce((a, b) => a + b, 0);

  function render() {
    const m = $('month').value;
    $('period').textContent = $('month').selectedOptions[0].text;
    const entries = audit.filter((e) => key(e.ts) === m);
    const redactions = entries.filter((e) => e.source !== 'blocked-send');
    const blocked = entries.filter((e) => e.source === 'blocked-send');

    $('stats').innerHTML = '';
    for (const [n, label] of [
      [redactions.reduce((a, e) => a + total(e.counts), 0), 'sensitive items redacted'],
      [redactions.length, 'redaction events'],
      [blocked.length, 'sends blocked until redacted'],
    ]) {
      const d = document.createElement('div');
      d.className = 'stat';
      d.innerHTML = `<b>${n.toLocaleString()}</b><span>${label}</span>`;
      $('stats').appendChild(d);
    }

    const byType = {};
    for (const e of redactions) for (const [t, n] of Object.entries(e.counts)) byType[t] = (byType[t] || 0) + n;
    $('byType').innerHTML = '<tr><th>Data type</th><th class="num">Items</th></tr>' +
      (Object.keys(byType).length
        ? Object.entries(byType).sort((a, b) => b[1] - a[1])
          .map(([t, n]) => `<tr><td>${P.TYPES[t] ? P.TYPES[t].label : t}</td><td class="num">${n}</td></tr>`).join('')
        : '<tr><td class="muted" colspan="2">No sensitive data detected this period.</td></tr>');

    const bySite = {};
    for (const e of entries) {
      const s = (bySite[e.site] ||= { items: 0, blocked: 0 });
      if (e.source === 'blocked-send') s.blocked++; else s.items += total(e.counts);
    }
    const esc = (s) => s.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
    $('bySite').innerHTML = '<tr><th>Service</th><th class="num">Items redacted</th><th class="num">Sends blocked</th></tr>' +
      (Object.keys(bySite).length
        ? Object.entries(bySite).map(([s, v]) => `<tr><td>${esc(s)}</td><td class="num">${v.items}</td><td class="num">${v.blocked}</td></tr>`).join('')
        : '<tr><td class="muted" colspan="3">No activity.</td></tr>');
  }

  $('month').addEventListener('change', render);
  $('print').addEventListener('click', () => window.print());
  render();
})();
