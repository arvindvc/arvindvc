(async () => {
  const P = globalThis.PIIShield;
  const { settings = {}, audit = [] } = await chrome.storage.local.get(['settings', 'audit']);
  const s = { ...P.DEFAULT_SETTINGS, ...settings };
  const box = document.getElementById('enabled');
  box.checked = s.enabled;
  box.addEventListener('change', async () => {
    const { settings: cur = {} } = await chrome.storage.local.get('settings');
    await chrome.storage.local.set({ settings: { ...P.DEFAULT_SETTINGS, ...cur, enabled: box.checked } });
  });
  const d = new Date();
  const start = new Date(d.getFullYear(), d.getMonth(), 1).getTime();
  const n = audit.filter((e) => e.ts >= start && e.source !== 'blocked-send')
    .reduce((a, e) => a + Object.values(e.counts).reduce((x, y) => x + y, 0), 0);
  document.getElementById('count').textContent = n.toLocaleString();
  document.getElementById('open').addEventListener('click', () => chrome.runtime.openOptionsPage());
})();
