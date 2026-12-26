import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { cjs, ROOT, throwsCode } from './helpers.mjs';

const opts = { root: ROOT };
const C = cjs.CODE;

test('drive letters and drive-relative paths are rejected', () => {
  for (const vector of ['C:\\secret', 'c:\\secret', 'C:foo', 'D:..\\secret', 'Z:/etc/passwd']) {
    throwsCode(() => cjs.resolveSafePath(vector, opts), C.WINDOWS_DRIVE, vector);
  }
});

test('UNC paths are rejected', () => {
  for (const vector of [
    '\\\\server\\share\\secret',
    '\\\\server\\share',
    '//server/share/secret',
    '//evil.example/share/file.txt'
  ]) {
    throwsCode(() => cjs.resolveSafePath(vector, opts), C.WINDOWS_UNC, vector);
  }
});

test('extended-length and device namespace prefixes are rejected', () => {
  for (const vector of [
    '\\\\?\\C:\\secret',
    '\\\\.\\pipe\\named',
    '\\\\?\\UNC\\server\\share',
    '\\\\.\\PhysicalDrive0'
  ]) {
    throwsCode(() => cjs.resolveSafePath(vector, opts), C.WINDOWS_PREFIX, vector);
  }
});

test('alternate data streams are rejected', () => {
  for (const vector of ['file.txt:hidden', ':stream', 'a/b.txt:$DATA', 'dir/:evil']) {
    throwsCode(() => cjs.resolveSafePath(vector, opts), C.ALTERNATE_DATA_STREAM, vector);
  }
});

test('all reserved Windows device names are rejected with and without extensions', () => {
  const base = ['CON', 'PRN', 'AUX', 'NUL'];
  const numbered = [];
  for (let i = 1; i <= 9; i += 1) {
    numbered.push('COM' + i, 'LPT' + i);
  }
  for (const name of [...base, ...numbered]) {
    for (const vector of [name, name.toLowerCase(), name + '.txt', name + '.', name + '.tar.gz']) {
      throwsCode(() => cjs.resolveSafePath(vector, opts), C.WINDOWS_DEVICE, vector);
    }
  }
});

test('multi-extension device names are rejected before the first dot', () => {
  for (const vector of ['con.txt.bak', 'CON.tar.gz', 'COM1.one.two', 'LPT9.tar.gz']) {
    throwsCode(() => cjs.resolveSafePath(vector, opts), C.WINDOWS_DEVICE, vector);
  }
  for (const vector of ['COM\u00B9.tar.gz', 'LPT\u00B2.one.two']) {
    throwsCode(() => cjs.resolveSafePath(vector, opts), C.UNICODE_NORMALIZATION, vector);
  }
});

test('non-device names that merely start with a device prefix are allowed', () => {
  for (const vector of ['COM10', 'COM10.tar.gz', 'LPT0', 'nulified', 'auxiliary.txt', 'converse.tar.gz']) {
    assert.equal(
      cjs.resolveSafePath(vector, opts),
      path.join(ROOT, vector)
    );
  }
});

test('trailing dots and spaces are rejected', () => {
  for (const vector of ['file.', 'file ', 'dir./file', 'dir /file', 'a..', 'a .']) {
    throwsCode(() => cjs.resolveSafePath(vector, opts), C.TRAILING_DOT_OR_SPACE, vector);
  }
});

test('backslash separators are rejected even without traversal', () => {
  for (const vector of ['a\\b', 'dir\\file.txt', 'a/b\\c']) {
    throwsCode(() => cjs.resolveSafePath(vector, opts), C.BACKSLASH_SEPARATOR, vector);
  }
});

test('sanitizeFilename removes Windows hazards and keeps a flat name', () => {
  assert.equal(cjs.sanitizeFilename('CON'), '_CON');
  assert.equal(cjs.sanitizeFilename('con.txt'), '_con.txt');
  assert.equal(cjs.sanitizeFilename('COM1.log'), '_COM1.log');
  assert.equal(cjs.sanitizeFilename('file.txt:hidden'), 'file.txt_hidden');
  assert.equal(cjs.sanitizeFilename('..\\..\\evil.txt'), 'evil.txt');
  assert.equal(cjs.sanitizeFilename('../../evil.txt'), 'evil.txt');
  assert.equal(cjs.sanitizeFilename('a/b/c.txt'), 'c.txt');
  assert.equal(cjs.sanitizeFilename('report?.txt'), 'report_.txt');
  assert.equal(cjs.sanitizeFilename('a<b>c|d"e'), 'a_b_c_d_e');
  assert.equal(cjs.sanitizeFilename('file.txt.'), 'file.txt');
  assert.equal(cjs.sanitizeFilename('file.txt  '), 'file.txt');
});

test('sanitizeFilename honors replacement, fallback and maxLength', () => {
  assert.equal(cjs.sanitizeFilename('a:b', { replacement: '-' }), 'a-b');
  assert.equal(cjs.sanitizeFilename('...', { fallback: 'file' }), '...'.replace(/[. ]+$/g, '') || 'file');
  assert.equal(cjs.sanitizeFilename('x'.repeat(300), { maxLength: 10 }), 'x'.repeat(10));
  assert.equal(cjs.sanitizeFilename('a/b.txt', { maxLength: 3 }), 'a/b.txt'.split('/').pop().slice(0, 3));
  throwsCode(
    () => cjs.sanitizeFilename('a:b', { replacement: '::' }),
    cjs.CODE.INVALID_INPUT
  );
});

test('sanitizeFilename rejects replacement characters that break the Windows invariant', () => {
  for (const replacement of [':', '*', '?', '"', '<', '>', '|', ' ', '.']) {
    throwsCode(
      () => cjs.sanitizeFilename('a:b', { replacement }),
      cjs.CODE.INVALID_INPUT,
      'replacement ' + JSON.stringify(replacement)
    );
  }
  assert.equal(cjs.sanitizeFilename('a:b', { replacement: '-' }), 'a-b');
});

test('sanitizeFilename rejects NFKC compatibility replacements and preserves safe behavior', () => {
  for (const replacement of [
    '\uFF1A', '\uFF0F', '\uFF0E', '\uFF0A', '\uFF3C', '\uFF1F',
    '\uFF02', '\uFF1C', '\uFF1E', '\uFF5C', '\u3000',
  ]) {
    throwsCode(
      () => cjs.sanitizeFilename('a:b', { replacement }),
      cjs.CODE.INVALID_INPUT,
      'replacement U+' + replacement.codePointAt(0).toString(16).toUpperCase()
    );
  }
  assert.equal(cjs.sanitizeFilename('a:b', { replacement: '_' }), 'a_b');
  assert.equal(cjs.sanitizeFilename('a:b', { replacement: '-' }), 'a-b');
  assert.equal(cjs.sanitizeFilename('', { fallback: 'CON' }), '_CON');
  assert.equal(cjs.sanitizeFilename('x'.repeat(300), { maxLength: 10 }), 'x'.repeat(10));
});

test('sanitizeFilename blocks NFKC device names formed by replacement characters', () => {
  const windowsDevice = (value) => /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])$/i.test(value.split('.', 1)[0]);
  for (const [replacement, input] of [
    ['\u00B9', 'COM:'],
    ['\u00B2', 'LPT:'],
    ['\uFF13', 'COM:'],
    ['\u00B9', 'COM:.txt'],
    ['\u00B2', 'LPT:.log'],
  ]) {
    const result = cjs.sanitizeFilename(input, { replacement });
    assert.equal(windowsDevice(result), false, input + ' literal ' + result);
    assert.equal(windowsDevice(result.normalize('NFKC')), false, input + ' NFKC ' + result);
  }
});

test('sanitizeFilename repeats the NFKC device check after truncation', () => {
  const windowsDevice = (value) => /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])$/i.test(value.split('.', 1)[0]);
  const result = cjs.sanitizeFilename('COM:x', { replacement: '\u00B9', maxLength: 4 });
  assert.equal(result.length <= 4, true, result);
  assert.equal(windowsDevice(result), false, result);
  assert.equal(windowsDevice(result.normalize('NFKC')), false, result + ' NFKC');
});

test('sanitizeFilename prefixes compatibility spellings of device names', () => {
  assert.equal(cjs.sanitizeFilename('COM\u00B9'), '_COM1');
  assert.equal(cjs.sanitizeFilename('LPT\u00B2.txt'), '_LPT2.txt');
  assert.equal(cjs.sanitizeFilename('CON.tar.gz'), '_CON.tar.gz');
  assert.equal(cjs.sanitizeFilename('COM\u00B9.tar.gz'), '_COM1.tar.gz');
});

test('sanitizeFilename decodes percent-encoded names when requested', () => {
  assert.equal(cjs.sanitizeFilename('%2e%2e%2fevil.txt', { decodeCheck: true }), 'evil.txt');
  assert.equal(cjs.sanitizeFilename('%2e%2e%2fevil.txt'), '%2e%2e%2fevil.txt');
});

test('sanitizeFilename handles a long internal space run quickly', () => {
  const input = 'name' + ' '.repeat(50000) + '.txt';
  const started = performance.now();
  const result = cjs.sanitizeFilename(input, { maxPathLength: 60000, maxLength: 60000 });
  const elapsed = performance.now() - started;
  assert.equal(result, input);
  assert.ok(elapsed < 1000, `sanitize took ${elapsed.toFixed(0)} ms`);
});

test('sanitizeFilename accepts one supplementary Unicode character as a replacement', () => {
  const replacement = '\u{1F4CE}';
  assert.equal(cjs.sanitizeFilename('notes:1.txt', { replacement }), 'notes' + replacement + '1.txt');
  for (const invalid of [replacement + 'x', '\uD800', '\uDC00', '']) {
    throwsCode(() => cjs.sanitizeFilename('notes:1.txt', { replacement: invalid }), C.INVALID_INPUT);
  }
});
