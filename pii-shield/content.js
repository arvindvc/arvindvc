/*
 * Runs on AI chat sites. Redacts sensitive data on paste, warns about (and can
 * block) typed sensitive data, and shows real values back in AI replies locally.
 * Nothing is sent anywhere except the placeholder text the user submits.
 */
(() => {
  'use strict';
  const P = globalThis.PIIShield;
  if (!P || globalThis.__piiShieldLoaded) return;
  globalThis.__piiShieldLoaded = true;

  const VAULT_KEY = 'vault:' + location.host;
  let settings = { ...P.DEFAULT_SETTINGS };
  let vault = P.createVault();
  let reentrant = false;

  // ------------------------------------------------------------ storage
  (async () => {
    try {
      const { settings: s } = await chrome.storage.local.get('settings');
      applySettings(s);
    } catch (_) { /* defaults */ }
    try {
      const got = await chrome.storage.session.get(VAULT_KEY);
      if (got[VAULT_KEY]) vault = P.createVault(got[VAULT_KEY]);
    } catch (_) { /* in-memory vault only */ }
    scheduleRehydrate();
  })();

  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'local' && changes.settings) applySettings(changes.settings.newValue);
    if (area === 'session' && changes[VAULT_KEY] && changes[VAULT_KEY].newValue) {
      vault = P.createVault(changes[VAULT_KEY].newValue);
    }
  });

  function applySettings(s) {
    settings = {
      ...P.DEFAULT_SETTINGS, ...(s || {}),
      detectors: { ...P.DEFAULT_SETTINGS.detectors, ...((s && s.detectors) || {}) },
    };
  }

  const detectOpts = () => ({ detectors: settings.detectors, clientNames: settings.clientNames });

  function saveVault() {
    try { chrome.storage.session.set({ [VAULT_KEY]: vault }); } catch (_) {}
  }

  function audit(matches, source) {
    const counts = P.countByType(matches);
    try {
      chrome.runtime.sendMessage({ type: 'audit', entry: { ts: Date.now(), site: location.host, source, counts } });
    } catch (_) {}
    return counts;
  }

  // ---------------------------------------------------- editable helpers
  const CE = '[contenteditable]:not([contenteditable="false"])';

  function editableRoot(node) {
    let el = node && node.nodeType === 1 ? node : node && node.parentElement;
    if (!el) return null;
    if (el.tagName === 'TEXTAREA') return el;
    if (el.tagName === 'INPUT' && /^(text|search|email|url|tel)?$/i.test(el.getAttribute('type') || '')) return el;
    let root = el.closest(CE);
    if (!root) return null;
    let up;
    while (root.parentElement && (up = root.parentElement.closest(CE))) root = up;
    return root;
  }

  const isField = (el) => el.tagName === 'TEXTAREA' || el.tagName === 'INPUT';
  const readText = (el) => (isField(el) ? el.value : el.innerText);

  function insertText(el, text) {
    if (isField(el)) {
      const start = el.selectionStart ?? el.value.length;
      const end = el.selectionEnd ?? start;
      el.setRangeText(text, start, end, 'end');
      el.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertFromPaste', data: text }));
      return;
    }
    // Rich editors (ProseMirror, Lexical, Quill...) handle a synthetic paste
    // event themselves, which keeps their internal state consistent.
    const dt = new DataTransfer();
    dt.setData('text/plain', text);
    const ev = new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true });
    reentrant = true;
    try { el.dispatchEvent(ev); } finally { reentrant = false; }
    if (!ev.defaultPrevented) document.execCommand('insertText', false, text);
  }

  function replaceAll(el, text) {
    if (isField(el)) {
      const setter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), 'value').set;
      setter.call(el, text);
      el.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertReplacementText', data: text }));
      return;
    }
    el.focus();
    const range = document.createRange();
    range.selectNodeContents(el);
    const sel = getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
    insertText(el, text);
  }

  // ---------------------------------------------------------------- paste
  document.addEventListener('paste', (e) => {
    if (reentrant || !settings.enabled || !e.clipboardData) return;
    const el = editableRoot(e.target) || editableRoot(document.activeElement);
    if (!el) return;
    const text = e.clipboardData.getData('text/plain');
    if (!text) return;
    const res = P.redact(text, vault, detectOpts());
    if (!res.matches.length) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    insertText(el, res.text);
    saveVault();
    const counts = audit(res.matches, 'paste');
    toast(`Redacted ${P.describeCounts(counts)} before it reached the AI.`, 'ok');
    hideBanner();
  }, true);

  // ------------------------------------------------ typed text: warn/block
  let inputTimer = 0;
  document.addEventListener('input', (e) => {
    if (!settings.enabled) return;
    const el = editableRoot(e.target);
    if (!el) return;
    clearTimeout(inputTimer);
    inputTimer = setTimeout(() => checkTyped(el), 350);
  }, true);

  function checkTyped(el) {
    const matches = P.findMatches(readText(el), detectOpts());
    if (matches.length) showBanner(el, matches, false);
    else hideBanner();
  }

  document.addEventListener('keydown', (e) => {
    if (!settings.enabled || !settings.blockOnEnter) return;
    if (e.key !== 'Enter' || e.shiftKey || e.isComposing) return;
    const el = editableRoot(e.target);
    if (!el) return;
    const matches = P.findMatches(readText(el), detectOpts());
    if (!matches.length) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    showBanner(el, matches, true);
    audit(matches, 'blocked-send');
  }, true);

  function redactField(el) {
    const res = P.redact(readText(el), vault, detectOpts());
    if (!res.matches.length) return hideBanner();
    replaceAll(el, res.text);
    saveVault();
    const counts = audit(res.matches, 'typed');
    hideBanner();
    toast(`Redacted ${P.describeCounts(counts)}.`, 'ok');
  }

  // -------------------------------------------- rehydrate AI replies locally
  const highlight = typeof Highlight === 'function' && CSS.highlights ? new Highlight() : null;
  if (highlight) CSS.highlights.set('pii-shield', highlight);
  let rehydrateTimer = 0;

  function scheduleRehydrate() {
    if (rehydrateTimer) return;
    rehydrateTimer = setTimeout(() => { rehydrateTimer = 0; rehydrate(); }, 150);
  }

  function rehydrate() {
    if (!settings.enabled || !settings.rehydrate || !document.body) return;
    if (!Object.keys(vault.rev).length) return;
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
      acceptNode(n) {
        if (!n.nodeValue || n.nodeValue.indexOf('_') < 0) return NodeFilter.FILTER_REJECT;
        const p = n.parentElement;
        if (!p || p.closest('textarea,input,script,style,' + CE)) return NodeFilter.FILTER_REJECT;
        return NodeFilter.FILTER_ACCEPT;
      },
    });
    const nodes = [];
    while (walker.nextNode()) nodes.push(walker.currentNode);
    for (const n of nodes) {
      const { text, spans } = P.rehydrateWithSpans(n.nodeValue, vault);
      if (!spans.length) continue;
      n.nodeValue = text;
      if (highlight) {
        for (const [s, e] of spans) {
          const r = new StaticRange({ startContainer: n, startOffset: s, endContainer: n, endOffset: e });
          highlight.add(r);
        }
      }
    }
    if (highlight) for (const r of highlight) if (!r.startContainer.isConnected) highlight.delete(r);
  }

  new MutationObserver(scheduleRehydrate).observe(document, { childList: true, subtree: true, characterData: true });

  // --------------------------------------------------------------- UI bits
  let host, shadow;
  function ui() {
    if (shadow) return shadow;
    host = document.createElement('pii-shield-ui');
    host.style.cssText = 'all:initial;position:fixed;z-index:2147483647;left:0;right:0;bottom:0;pointer-events:none';
    shadow = host.attachShadow({ mode: 'open' });
    shadow.innerHTML = `<style>
      :host{font:14px/1.4 system-ui,-apple-system,Segoe UI,sans-serif}
      .wrap{display:flex;flex-direction:column;align-items:center;gap:8px;padding:0 16px 96px}
      .card{font:14px/1.4 system-ui,-apple-system,'Segoe UI',sans-serif;pointer-events:auto;max-width:560px;width:max-content;box-sizing:border-box;
        border-radius:10px;padding:10px 14px;box-shadow:0 6px 24px rgba(0,0,0,.18);
        display:flex;gap:12px;align-items:center;color:#111;background:#fff;border:1px solid #e5e7eb}
      .ok{border-left:4px solid #16a34a}
      .warn{border-left:4px solid #d97706;background:#fffbeb}
      .block{border-left:4px solid #dc2626;background:#fef2f2}
      button{font:inherit;border:0;border-radius:6px;padding:6px 10px;cursor:pointer}
      .primary{background:#111827;color:#fff}.ghost{background:transparent;color:#374151}
      b{font-weight:600}
    </style><div class="wrap"><div id="banner"></div><div id="toast"></div></div>`;
    (document.body || document.documentElement).appendChild(host);
    if (highlight) {
      const st = document.createElement('style');
      st.textContent = '::highlight(pii-shield){background-color:rgba(250,204,21,.35)}';
      (document.head || document.documentElement).appendChild(st);
    }
    return shadow;
  }

  let toastTimer = 0;
  function toast(msg, kind) {
    const slot = ui().getElementById('toast');
    slot.innerHTML = '';
    const card = document.createElement('div');
    card.className = 'card ' + kind;
    card.setAttribute('role', 'status');
    card.textContent = '🛡 ' + msg;
    slot.appendChild(card);
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { slot.innerHTML = ''; }, 4000);
  }

  function showBanner(el, matches, blocked) {
    const slot = ui().getElementById('banner');
    slot.innerHTML = '';
    const card = document.createElement('div');
    card.className = 'card ' + (blocked ? 'block' : 'warn');
    card.setAttribute('role', 'alert');
    const msg = document.createElement('span');
    msg.innerHTML = blocked ? '<b>Send blocked.</b> ' : '<b>Sensitive data in your message:</b> ';
    msg.appendChild(document.createTextNode(P.describeCounts(P.countByType(matches)) + '.'));
    const fix = document.createElement('button');
    fix.className = 'primary';
    fix.textContent = 'Redact now';
    fix.addEventListener('click', () => redactField(el));
    const dismiss = document.createElement('button');
    dismiss.className = 'ghost';
    dismiss.textContent = 'Dismiss';
    dismiss.addEventListener('click', hideBanner);
    card.append(msg, fix, dismiss);
    slot.appendChild(card);
  }

  function hideBanner() {
    if (shadow) shadow.getElementById('banner').innerHTML = '';
  }
})();
