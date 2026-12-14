const test = require('node:test');
const assert = require('node:assert/strict');
const P = require('../detectors.js');

const types = (text, opts) => P.findMatches(text, opts).map((m) => [m.type, m.value]);

test('SSN: separated formats, validity rules', () => {
  assert.deepEqual(types('SSN 123-45-6789 on file'), [['SSN', '123-45-6789']]);
  assert.deepEqual(types('ssn 123 45 6789'), [['SSN', '123 45 6789']]);
  assert.deepEqual(types('000-12-3456 666-12-3456 123-00-4567 123-45-0000'), []);
  assert.deepEqual(types('mixed sep 123-45 6789'), []);
});

test('SSN: bare 9 digits need a keyword', () => {
  assert.deepEqual(types('Order 123456789 shipped'), []);
  assert.deepEqual(types("Employee's social security number\n123456789"), [['SSN', '123456789']]);
});

test('ITIN', () => {
  assert.deepEqual(types('ITIN 912-70-1234'), [['ITIN', '912-70-1234']]);
  assert.deepEqual(types('912-40-1234'), []);
});

test('EIN: hyphenated with valid prefix, or keyword', () => {
  assert.deepEqual(types('Employer EIN 12-3456789'), [['EIN', '12-3456789']]);
  assert.deepEqual(types('07-1234567'), []);
  assert.deepEqual(types('FEIN: 123456789'), [['EIN', '123456789']]);
});

test('Routing (ABA checksum) and account numbers', () => {
  const r = types('Routing number: 021000021, Account #: 4455667788');
  assert.deepEqual(r, [['ROUTING', '021000021'], ['ACCOUNT', '4455667788']]);
  assert.deepEqual(types('routing 021000022'), []); // bad checksum
  assert.deepEqual(types('account 2023'), []);
});

test('Card numbers (Luhn)', () => {
  assert.deepEqual(types('card 4111 1111 1111 1111'), [['CARD', '4111 1111 1111 1111']]);
  assert.deepEqual(types('card 4111 1111 1111 1112'), []);
});

test('Email, phone, DOB', () => {
  assert.deepEqual(types('mail jane.doe@example.com or (415) 555-2671'), [
    ['EMAIL', 'jane.doe@example.com'], ['PHONE', '(415) 555-2671'],
  ]);
  assert.deepEqual(types('DOB: 04/12/1987'), [['DOB', '04/12/1987']]);
  assert.deepEqual(types('Invoice dated 04/12/1987'), []);
});

test('Client names from list, case-insensitive, whole words', () => {
  const opts = { clientNames: ['Jane Doe', 'Acme Holdings LLC', 'Doe'] };
  assert.deepEqual(types('Return for JANE DOE and acme holdings llc', opts), [
    ['CLIENT', 'JANE DOE'], ['CLIENT', 'acme holdings llc'],
  ]);
  assert.deepEqual(types('Doer is not Doe', opts), [['CLIENT', 'Doe']]);
});

test('Detectors can be switched off', () => {
  assert.deepEqual(types('a@b.co', { detectors: { EMAIL: false } }), []);
});

test('redact + rehydrate round trip with stable tokens', () => {
  const vault = P.createVault();
  const opts = { clientNames: ['Jane Doe'] };
  const src = 'Jane Doe, SSN 123-45-6789. Spouse SSN 234-56-7890. Jane Doe again: 123-45-6789';
  const { text, matches } = P.redact(src, vault, opts);
  assert.equal(text, '[CLIENT_1], SSN [SSN_1]. Spouse SSN [SSN_2]. [CLIENT_1] again: [SSN_1]');
  assert.equal(matches.length, 5);
  assert.deepEqual(P.countByType(matches), { CLIENT: 2, SSN: 3 });
  // AI reply sometimes drops the brackets
  assert.equal(P.rehydrate('Dear CLIENT_1, your [SSN_2] is noted. [SSN_9] unknown.', vault),
    'Dear Jane Doe, your 234-56-7890 is noted. [SSN_9] unknown.');
  // Vault survives serialization
  const v2 = P.createVault(JSON.parse(JSON.stringify(vault)));
  assert.equal(P.redact('ssn 123-45-6789', v2).text, 'ssn [SSN_1]');
});

test('Already-redacted text is left alone', () => {
  const vault = P.createVault();
  assert.equal(P.redact('[SSN_1] and [CLIENT_2]', vault).matches.length, 0);
});

test('Realistic W-2 style paste', () => {
  const w2 = `a Employee's social security number 123-45-6789
b Employer identification number (EIN) 12-3456789
c Employer's name: Acme Holdings LLC
e Employee: Jane Doe, 12 Main St
Wages 84,500.00  Federal tax withheld 9,120.00
Direct deposit routing 021000021 account 000123456789`;
  const { text, matches } = P.redact(w2, P.createVault(), { clientNames: ['Jane Doe', 'Acme Holdings LLC'] });
  assert.deepEqual(P.countByType(matches), { SSN: 1, EIN: 1, CLIENT: 2, ROUTING: 1, ACCOUNT: 1 });
  assert.ok(!/123-45-6789|12-3456789|021000021|000123456789|Jane Doe/.test(text));
  assert.ok(text.includes('84,500.00')); // money amounts untouched
});
