/*
 * PII Shield detection + tokenization engine.
 * Pure functions, no DOM access. Loaded as a classic script in the extension
 * (exposes globalThis.PIIShield) and as a CommonJS module in Node tests.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.PIIShield = api;
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // ---------------------------------------------------------------- config
  const TYPES = {
    SSN: { short: 'SSN', label: 'Social Security number', token: 'SSN' },
    ITIN: { short: 'ITIN', label: 'ITIN', token: 'ITIN' },
    EIN: { short: 'EIN', label: 'Employer ID number (EIN)', token: 'EIN' },
    ROUTING: { short: 'routing number', label: 'Bank routing number', token: 'ROUTING' },
    ACCOUNT: { short: 'account number', label: 'Bank account number', token: 'ACCOUNT' },
    CARD: { short: 'card number', label: 'Payment card number', token: 'CARD' },
    DOB: { short: 'date of birth', label: 'Date of birth', token: 'DOB' },
    EMAIL: { short: 'email address', label: 'Email address', token: 'EMAIL' },
    PHONE: { short: 'phone number', label: 'Phone number', token: 'PHONE' },
    CLIENT: { short: 'client name', label: 'Client name', token: 'CLIENT' },
  };

  const DEFAULT_SETTINGS = {
    enabled: true,
    rehydrate: true, // show real values in AI replies, locally only
    blockOnEnter: true, // stop Enter-to-send when typed text has PII
    firmName: '',
    clientNames: [],
    detectors: Object.fromEntries(Object.keys(TYPES).map((t) => [t, true])),
  };

  // Lower number wins when two detectors claim overlapping text.
  const PRIORITY = {
    CLIENT: 0, ROUTING: 1, ACCOUNT: 2, EIN: 3, SSN: 4, ITIN: 4,
    CARD: 5, DOB: 6, EMAIL: 7, PHONE: 8,
  };

  // ---------------------------------------------------------- validators
  const onlyDigits = (s) => s.replace(/\D/g, '');

  function isValidSSN(d) {
    if (!/^\d{9}$/.test(d)) return false;
    const area = d.slice(0, 3), group = d.slice(3, 5), serial = d.slice(5);
    if (area === '000' || area === '666' || area[0] === '9') return false;
    if (group === '00' || serial === '0000') return false;
    return true;
  }

  function isValidITIN(d) {
    if (!/^9\d{8}$/.test(d)) return false;
    const g = Number(d.slice(3, 5));
    return (g >= 50 && g <= 65) || (g >= 70 && g <= 88) ||
      (g >= 90 && g <= 92) || (g >= 94 && g <= 99);
  }

  // IRS-assigned EIN prefixes.
  const EIN_PREFIXES = new Set(
    ('01 02 03 04 05 06 10 11 12 13 14 15 16 20 21 22 23 24 25 26 27 30 31 32 ' +
      '33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 50 51 52 53 54 55 56 57 ' +
      '58 59 60 61 62 63 64 65 66 67 68 71 72 73 74 75 76 77 80 81 82 83 84 85 ' +
      '86 87 88 90 91 92 93 94 95 98 99').split(' ')
  );
  const isValidEIN = (d) => /^\d{9}$/.test(d) && EIN_PREFIXES.has(d.slice(0, 2));

  function isValidRouting(d) {
    if (!/^\d{9}$/.test(d)) return false;
    const p = Number(d.slice(0, 2));
    if (!((p <= 12) || (p >= 21 && p <= 32) || (p >= 61 && p <= 72) || p === 80)) return false;
    const n = d.split('').map(Number);
    const sum = 3 * (n[0] + n[3] + n[6]) + 7 * (n[1] + n[4] + n[7]) + (n[2] + n[5] + n[8]);
    return sum % 10 === 0;
  }

  function luhn(d) {
    let sum = 0, dbl = false;
    for (let i = d.length - 1; i >= 0; i--) {
      let x = d.charCodeAt(i) - 48;
      if (dbl) { x *= 2; if (x > 9) x -= 9; }
      sum += x; dbl = !dbl;
    }
    return sum % 10 === 0;
  }

  const keywordBefore = (text, idx, re, win = 40) =>
    re.test(text.slice(Math.max(0, idx - win), idx));

  const KW_SSN = /\b(ssn|ss#|social security|soc\.? ?sec|tin|taxpayer id(entification)?|itin)\b/i;
  const KW_EIN = /\b(ein|fein|employer id(entification)?( no\.?| number| #)?|federal tax id)\b/i;
  const KW_ROUTING = /\b(routing|aba|rtn|transit)\b/i;

  // ----------------------------------------------------------- detectors
  function* matchAll(re, text) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(text))) {
      yield m;
      if (m[0].length === 0) re.lastIndex++;
    }
  }

  const DETECTORS = {
    SSN(text, out) {
      // Separated forms: 123-45-6789 / 123 45 6789. Same separator both places.
      for (const m of matchAll(/(?<![\d-])(\d{3})([- ])(\d{2})\2(\d{4})(?![\d-])/g, text)) {
        const d = m[1] + m[3] + m[4];
        if (isValidSSN(d)) out.push(hit('SSN', m.index, m[0]));
        else if (isValidITIN(d)) out.push(hit('ITIN', m.index, m[0]));
      }
      // Bare 9 digits only with an SSN/TIN keyword nearby.
      for (const m of matchAll(/(?<![\d-])\d{9}(?![\d-])/g, text)) {
        if (!keywordBefore(text, m.index, KW_SSN)) continue;
        if (isValidSSN(m[0])) out.push(hit('SSN', m.index, m[0]));
        else if (isValidITIN(m[0])) out.push(hit('ITIN', m.index, m[0]));
      }
    },
    ITIN() { /* produced by the SSN detector */ },
    EIN(text, out) {
      for (const m of matchAll(/(?<![\d-])\d{2}-\d{7}(?![\d-])/g, text)) {
        if (isValidEIN(onlyDigits(m[0]))) out.push(hit('EIN', m.index, m[0]));
      }
      for (const m of matchAll(/(?<![\d-])\d{9}(?![\d-])/g, text)) {
        if (keywordBefore(text, m.index, KW_EIN) && isValidEIN(m[0])) out.push(hit('EIN', m.index, m[0]));
      }
    },
    ROUTING(text, out) {
      for (const m of matchAll(/(?<![\d-])\d{9}(?![\d-])/g, text)) {
        if (keywordBefore(text, m.index, KW_ROUTING) && isValidRouting(m[0])) out.push(hit('ROUTING', m.index, m[0]));
      }
    },
    ACCOUNT(text, out) {
      const re = /\b(?:account|acct)\.?(?:\s*(?:number|num|no\.?|#))?\s*[:#]?\s*((?:\d[ -]?){5,16}\d)(?![\d-])/dgi;
      for (const m of matchAll(re, text)) {
        const [s, e] = m.indices[1];
        const len = onlyDigits(m[1]).length;
        if (len >= 6 && len <= 17) out.push({ type: 'ACCOUNT', start: s, end: e, value: m[1] });
      }
    },
    CARD(text, out) {
      for (const m of matchAll(/(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])/g, text)) {
        const d = onlyDigits(m[0]);
        if (d.length >= 13 && d.length <= 19 && /^[3-6]/.test(d) && luhn(d)) out.push(hit('CARD', m.index, m[0]));
      }
    },
    DOB(text, out) {
      const re = /\b(?:dob|d\.o\.b\.?|date of birth|birth ?date|born(?: on)?)\b\s*[:\-]?\s*(\d{1,2}[\/.-]\d{1,2}[\/.-]\d{2,4}|\d{4}-\d{2}-\d{2}|(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\.? \d{1,2},? \d{4})/dgi;
      for (const m of matchAll(re, text)) {
        const [s, e] = m.indices[1];
        out.push({ type: 'DOB', start: s, end: e, value: m[1] });
      }
    },
    EMAIL(text, out) {
      for (const m of matchAll(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, text)) {
        out.push(hit('EMAIL', m.index, m[0]));
      }
    },
    PHONE(text, out) {
      const re = /(?<![\d-])(?:\+?1[\s.-]?)?(?:\(([2-9]\d{2})\)|([2-9]\d{2}))[\s.-]?[2-9]\d{2}[\s.-]?\d{4}(?![\d-])/g;
      for (const m of matchAll(re, text)) out.push(hit('PHONE', m.index, m[0]));
    },
    CLIENT(text, out, opts) {
      const re = clientRegex(opts.clientNames);
      if (!re) return;
      for (const m of matchAll(re, text)) out.push(hit('CLIENT', m.index, m[0]));
    },
  };

  function hit(type, start, value) {
    return { type, start, end: start + value.length, value };
  }

  const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  let clientCache = { key: null, re: null };
  function clientRegex(names) {
    const list = (names || [])
      .map((n) => String(n).trim().replace(/\s+/g, ' '))
      .filter((n) => n.length >= 2);
    const key = list.join('\u0000');
    if (clientCache.key === key) return clientCache.re;
    let re = null;
    if (list.length) {
      list.sort((a, b) => b.length - a.length); // longest first
      const alt = list.map((n) => escapeRe(n).replace(/ /g, '\\s+')).join('|');
      re = new RegExp(`(?<![\\p{L}\\p{N}])(?:${alt})(?![\\p{L}\\p{N}])`, 'giu');
    }
    clientCache = { key, re };
    return re;
  }

  // ---------------------------------------------------------------- core
  function findMatches(text, opts = {}) {
    if (!text) return [];
    const enabled = { ...DEFAULT_SETTINGS.detectors, ...(opts.detectors || {}) };
    const raw = [];
    for (const type of Object.keys(DETECTORS)) {
      const on = type === 'SSN' ? (enabled.SSN || enabled.ITIN) : enabled[type];
      if (on) DETECTORS[type](text, raw, opts);
    }
    const found = raw.filter((m) => enabled[m.type]);
    found.sort((a, b) => a.start - b.start || PRIORITY[a.type] - PRIORITY[b.type] || (b.end - b.start) - (a.end - a.start));
    // Resolve overlaps: walk by start; on overlap keep higher priority.
    const kept = [];
    for (const m of found) {
      const last = kept[kept.length - 1];
      if (!last || m.start >= last.end) { kept.push(m); continue; }
      if (PRIORITY[m.type] < PRIORITY[last.type]) kept[kept.length - 1] = m;
    }
    // A replacement may now overlap its predecessor; final clean pass.
    const out = [];
    for (const m of kept) if (!out.length || m.start >= out[out.length - 1].end) out.push(m);
    return out;
  }

  function createVault(saved) {
    return {
      map: { ...(saved && saved.map) },
      rev: { ...(saved && saved.rev) },
      counters: { ...(saved && saved.counters) },
    };
  }

  function normalizeValue(type, value) {
    if (type === 'EMAIL' || type === 'CLIENT') return value.toLowerCase().replace(/\s+/g, ' ').trim();
    if (type === 'DOB') return value.toLowerCase();
    return onlyDigits(value);
  }

  function tokenFor(vault, type, value) {
    const key = type + ':' + normalizeValue(type, value);
    if (vault.map[key]) return vault.map[key];
    const n = (vault.counters[type] || 0) + 1;
    vault.counters[type] = n;
    const token = `[${TYPES[type].token}_${n}]`;
    vault.map[key] = token;
    vault.rev[token] = value;
    return token;
  }

  /** Replace every detected item with a stable placeholder token. */
  function redact(text, vault, opts = {}) {
    const matches = findMatches(text, opts);
    if (!matches.length) return { text, matches };
    let out = '', pos = 0;
    for (const m of matches) {
      out += text.slice(pos, m.start) + tokenFor(vault, m.type, m.value);
      pos = m.end;
    }
    out += text.slice(pos);
    return { text: out, matches };
  }

  const TOKEN_NAMES = Object.values(TYPES).map((t) => t.token).join('|');
  const TOKEN_RE = new RegExp(`\\[?\\b(${TOKEN_NAMES})_(\\d+)\\b\\]?`, 'g');

  /** Swap placeholder tokens back to the real values. Returns spans of replaced text. */
  function rehydrateWithSpans(text, vault) {
    const spans = [];
    if (!text || !vault || !Object.keys(vault.rev).length) return { text, spans };
    let out = '', pos = 0;
    TOKEN_RE.lastIndex = 0;
    let m;
    while ((m = TOKEN_RE.exec(text))) {
      const real = vault.rev[`[${m[1]}_${m[2]}]`];
      if (real === undefined) continue;
      out += text.slice(pos, m.index);
      spans.push([out.length, out.length + real.length]);
      out += real;
      pos = m.index + m[0].length;
    }
    if (!spans.length) return { text, spans };
    return { text: out + text.slice(pos), spans };
  }

  const rehydrate = (text, vault) => rehydrateWithSpans(text, vault).text;

  function countByType(matches) {
    const c = {};
    for (const m of matches) c[m.type] = (c[m.type] || 0) + 1;
    return c;
  }

  function describeCounts(counts) {
    return Object.entries(counts)
      .map(([t, n]) => {
        const w = TYPES[t].short;
        return `${n} ${n === 1 ? w : w === 'date of birth' ? 'dates of birth' : w + 's'}`;
      })
      .join(', ');
  }

  return {
    TYPES, DEFAULT_SETTINGS, findMatches, redact, rehydrate, rehydrateWithSpans,
    createVault, countByType, describeCounts,
    _internal: { isValidSSN, isValidITIN, isValidEIN, isValidRouting, luhn },
  };
});
