/* Service worker: owns the audit log. Only counts are logged, never values. */
const MAX_ENTRIES = 20000;

function allowContentScriptSession() {
  // Lets content scripts keep the placeholder↔value vault in session storage
  // (memory only, cleared when the browser closes).
  chrome.storage.session.setAccessLevel({ accessLevel: 'TRUSTED_AND_UNTRUSTED_CONTEXTS' }).catch(() => {});
}
chrome.runtime.onInstalled.addListener((details) => {
  allowContentScriptSession();
  if (details.reason === 'install') chrome.runtime.openOptionsPage();
});
chrome.runtime.onStartup.addListener(allowContentScriptSession);
allowContentScriptSession();

let queue = Promise.resolve();
function appendAudit(entry) {
  queue = queue.then(async () => {
    const { audit = [] } = await chrome.storage.local.get('audit');
    audit.push(entry);
    if (audit.length > MAX_ENTRIES) audit.splice(0, audit.length - MAX_ENTRIES);
    await chrome.storage.local.set({ audit });
  }).catch(() => {});
  return queue;
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || !msg || msg.type !== 'audit' || !msg.entry) return;
  const e = msg.entry;
  const counts = {};
  for (const [k, v] of Object.entries(e.counts || {})) if (Number.isFinite(v)) counts[String(k)] = v;
  appendAudit({
    ts: Number(e.ts) || Date.now(),
    site: String(e.site || '').slice(0, 100),
    source: String(e.source || '').slice(0, 20),
    counts,
  }).then(() => sendResponse({ ok: true }));
  return true;
});
