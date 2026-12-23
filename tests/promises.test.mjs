import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { cjs, ROOT, tempDir, throwsCode } from './helpers.mjs';

const C = cjs.CODE;

/** Real root with a link inside it. Returns null where links need privileges. */
function linkedRoot(t, label) {
  const temp = tempDir(label);
  t.after(temp.cleanup);
  const base = fs.realpathSync(temp.dir);
  const root = path.join(base, 'root');
  fs.mkdirSync(path.join(root, 'real'), { recursive: true });
  try {
    fs.symlinkSync(path.join(root, 'real'), path.join(root, 'link'), 'dir');
  } catch (error) {
    if (error.code !== 'EPERM') throw error;
    t.skip('symlinks are not available');
    return null;
  }
  return { base, root };
}

/* ------------------------- Per-call cage options ------------------------- */

test('a per-call allowSymlinksInsideRoot: false tightens a permissive cage', (t) => {
  const made = linkedRoot(t, 'tighten');
  if (!made) return;
  const cage = cjs.createCage(made.root, { allowSymlinksInsideRoot: true });
  assert.equal(cage.realpathCheck('link'), path.join(made.root, 'real'));
  for (const method of ['realpathCheck', 'assertInside']) {
    throwsCode(() => cage[method]('link', { allowSymlinksInsideRoot: false }), C.FORBIDDEN_SYMLINK, method);
  }
  throwsCode(() => cage.validateBatch(['link'], { allowSymlinksInsideRoot: false }), C.FORBIDDEN_SYMLINK);
});

test('a per-call allowSymlinksInsideRoot: true loosens a strict cage for that call only', (t) => {
  const made = linkedRoot(t, 'loosen');
  if (!made) return;
  const cage = cjs.createCage(made.root);
  assert.equal(cage.realpathCheck('link', { allowSymlinksInsideRoot: true }), path.join(made.root, 'real'));
  throwsCode(() => cage.realpathCheck('link'), C.FORBIDDEN_SYMLINK);
});

test('only noSymlinks: false turns the strict symlink policy off', (t) => {
  const made = linkedRoot(t, 'strict-values');
  if (!made) return;
  for (const value of [undefined, null, 0, 'true', 1]) {
    throwsCode(() => cjs.createCage(made.root, { noSymlinks: value }).realpathCheck('link'), C.FORBIDDEN_SYMLINK, 'create ' + value);
    throwsCode(() => cjs.createCage(made.root).realpathCheck('link', { noSymlinks: value }), C.FORBIDDEN_SYMLINK, 'call ' + value);
  }
});

test('an undefined option keeps the safe default', () => {
  throwsCode(() => cjs.validateArchiveEntry('%2e%2e/x', { decodeCheck: undefined }), C.ENCODED_TRAVERSAL);
  const guard = cjs.createArchiveGuard({ caseInsensitive: undefined });
  guard.validate('A');
  throwsCode(() => guard.validate('a'), C.ARCHIVE_COLLISION);
  const cage = cjs.createCage(ROOT, { decodeCheck: true });
  throwsCode(() => cage.resolve('%2e%2e/x', { decodeCheck: undefined }), C.ENCODED_TRAVERSAL);
});

test('validateBatch honors a per-call caseInsensitive option', () => {
  const sensitive = cjs.createCage(ROOT, { caseInsensitive: false });
  throwsCode(() => sensitive.validateBatch(['A', 'a'], { caseInsensitive: true }), C.DUPLICATE_PATH);
  assert.equal(cjs.createCage(ROOT).validateBatch(['A', 'a'], { caseInsensitive: false }).length, 2);
});

/* ------------------------- Absolute candidates ------------------------- */

test('absolute candidates get the same name checks as relative ones', (t) => {
  const temp = tempDir('absolute-names');
  t.after(temp.cleanup);
  const root = fs.realpathSync(temp.dir);
  const cage = cjs.createCage(root, { decodeCheck: true });
  const names = ['CON', 'a.txt:stream', 'a\nb', 'a\u202eb', 'x.', '%2e%2e%2fz', '\u2025/q'];
  if (path.sep === '/') names.push('a\\b');
  for (const name of names) {
    let relative;
    try { cage.realpathCheck(name); } catch (error) { relative = error; }
    assert.ok(relative, name);
    const absolute = root + path.sep + name;
    const error = throwsCode(() => cage.realpathCheck(absolute), relative.code, JSON.stringify(name));
    assert.equal(error.input, absolute);
  }
  throwsCode(() => cage.realpathCheck(root + path.sep + 'abc', { maxPathLength: 2 }), C.LIMIT_EXCEEDED);
  assert.equal(cage.realpathCheck(root), root);
  assert.equal(cage.realpathCheck(path.join(root, 'ok.txt')), path.join(root, 'ok.txt'));
});

test('a path returned by the cage is accepted by the same cage', (t) => {
  const made = linkedRoot(t, 'round-trip');
  if (!made) return;
  const cage = cjs.createCage(path.join(made.root, 'link'), { allowSymlinksInsideRoot: true });
  const once = cage.realpathCheck('new.txt');
  assert.equal(once, path.join(made.root, 'real', 'new.txt'));
  assert.equal(cage.realpathCheck(once), once);
  throwsCode(() => cage.realpathCheck(path.join(made.root, 'other')), C.OUTSIDE_ROOT);
});

test('a root below a regular file never leaks a raw system error', (t) => {
  const temp = tempDir('root-below-file');
  t.after(temp.cleanup);
  const file = path.join(fs.realpathSync(temp.dir), 'file');
  fs.writeFileSync(file, '');
  assert.equal(cjs.createCage(path.join(file, 'x')).root, path.join(file, 'x'));
  throwsCode(() => cjs.createCage(path.join(file, 'x'), { mustExist: true }), C.INVALID_ROOT);
});

/* ------------------------- Names ------------------------- */

test('reserved names with a space before the dot and console names are rejected', () => {
  for (const name of ['CON .txt', 'nul  .tar.gz', 'CONIN$', 'conout$.txt']) {
    throwsCode(() => cjs.resolveSafePath(name, { root: ROOT }), C.WINDOWS_DEVICE, name);
    throwsCode(() => cjs.validateArchiveEntry('d/' + name), C.WINDOWS_DEVICE, name);
    assert.equal(cjs.sanitizeFilename(name), '_' + name);
  }
  for (const name of ['CONSOLE.txt', 'CON a.txt', 'CONIN', 'a CON.txt']) {
    assert.equal(cjs.sanitizeFilename(name), name);
    assert.equal(cjs.resolveSafePath(name, { root: ROOT }), path.join(ROOT, name));
  }
});

test('the Arabic letter mark is treated like the other bidirectional controls', () => {
  throwsCode(() => cjs.resolveSafePath('a\u061cb', { root: ROOT }), C.CONTROL_CHARACTER);
  assert.equal(cjs.sanitizeFilename('a\u061cb'), 'a_b');
});

test('decodeCheck rejects input that is still encoded after the last layer', () => {
  let value = '%2e%2e%2fx';
  for (let layer = 1; layer <= 12; layer += 1) {
    throwsCode(() => cjs.resolveSafePath(value, { root: ROOT, decodeCheck: true }), C.ENCODED_TRAVERSAL, 'layer ' + layer);
    throwsCode(() => cjs.validateArchiveEntry(value), C.ENCODED_TRAVERSAL, 'entry layer ' + layer);
    value = value.replace(/%/g, '%25');
  }
  for (const benign of ['100%', 'a%20b', '50%25']) {
    assert.equal(cjs.resolveSafePath(benign, { root: ROOT, decodeCheck: true }), path.join(ROOT, benign));
  }
});

test('a default length filename fits in 255 bytes and never ends in half a character', (t) => {
  const temp = tempDir('long-names');
  t.after(temp.cleanup);
  for (const input of ['\u{1F600}'.repeat(300), 'a' + '\u{1F600}'.repeat(300), '\u65e5'.repeat(120) + '.pdf']) {
    const name = cjs.sanitizeFilename(input);
    assert.ok(Buffer.byteLength(name) <= 255, String(Buffer.byteLength(name)));
    assert.ok(Buffer.byteLength(name) > 250);
    assert.equal(Buffer.from(name).toString(), name);
    fs.writeFileSync(path.join(temp.dir, name), 'x');
  }
  assert.equal(cjs.sanitizeFilename('x'.repeat(300)), 'x'.repeat(255));
  assert.equal(cjs.sanitizeFilename('ab\u{1F600}', { maxLength: 3 }), 'ab');
  assert.equal(cjs.sanitizeFilename('\u65e5'.repeat(300), { maxLength: 300 }).length, 300);
});

/* ------------------------- Collisions ------------------------- */

test('names that macOS stores as one file collide', () => {
  const pairs = [
    ['stra\u00dfe', 'STRASSE'], ['\u017f', 's'], ['\u03c2', '\u03c3'], ['\ufb01', 'fi'],
    ['\u00b5', '\u03bc'], ['\u0390', '\u1fd3'], ['\u01f0', 'J\u030c'], ['\u0149', '\u02bcN']
  ];
  for (const [first, second] of pairs) {
    for (const [a, b] of [[first, second], [second, first]]) {
      throwsCode(() => cjs.createArchiveGuard().validateBatch([a, b]), C.ARCHIVE_COLLISION, a + ' ' + b);
      throwsCode(() => cjs.createCage(ROOT).validateBatch([a, b]), C.DUPLICATE_PATH, a + ' ' + b);
    }
  }
  // The dotless i is its own letter on every filesystem.
  assert.equal(cjs.createArchiveGuard().validateBatch(['\u0131l\u0131k', 'ilik']).length, 2);
  assert.equal(cjs.createArchiveGuard({ caseInsensitive: false }).validateBatch(['\u00df', 'ss']).length, 2);
});

/* ------------------------- Package ------------------------- */

test('require() users get CommonJS type declarations identical to the ESM ones', () => {
  const read = (name) => fs.readFileSync(new URL('../' + name, import.meta.url), 'utf8');
  const entry = JSON.parse(read('package.json')).exports['.'];
  assert.equal(entry.require.types, './types/index.d.cts');
  assert.equal(entry.require.default, './cjs/index.cjs');
  assert.equal(read('types/index.d.cts'), read('types/index.d.ts'));
});

/* ------------------------- Link chains ------------------------- */

const link = (name, linkTarget) => ({ path: name, type: 'symlink', linkTarget });

test('symlink entries cannot be combined to leave the archive root', () => {
  const chains = [
    [link('x/y/d', '../..'), link('x/y/e', 'd/../out')],
    [link('x/y/e', 'd/../out'), link('x/y/d', '../..')],
    [link('p/q', '..'), link('p/q/l', '../x')],
    [link('p/q/l', '../x'), link('p/q', '..')],
    [link('P/Q', '..'), 'p/q/file'],
    [link('x/y/d', '../..'), { path: 'h', type: 'hardlink', linkTarget: 'x/y/d/../../out' }],
    ['a/b/c.txt', link('a', 'z')]
  ];
  for (const chain of chains) {
    const label = JSON.stringify(chain);
    throwsCode(() => cjs.createArchiveGuard({ allowSymlinks: true, allowHardlinks: true }).validateBatch(chain), C.ARCHIVE_LINK, label);
    const state = { seen: new Set(), files: 0, totalSize: 0 };
    throwsCode(() => chain.forEach((entry) => cjs.validateArchiveEntry(entry, { allowSymlinks: true, allowHardlinks: true, state })), C.ARCHIVE_LINK, label);
  }
  const guard = cjs.createArchiveGuard({ allowSymlinks: true });
  guard.validateBatch([link('lib/so', '../real/so.1'), link('current', 'releases/1'), 'currently/a', 'real/so.1']);
  guard.reset();
  guard.validate('current/a');
});

test('symlinks on disk cannot be combined to leave the root', (t) => {
  const made = linkedRoot(t, 'chain');
  if (!made) return;
  const { base, root } = made;
  fs.mkdirSync(path.join(root, 'x', 'y'), { recursive: true });
  fs.mkdirSync(path.join(base, 'out'));
  fs.writeFileSync(path.join(base, 'out', 'secret'), 's');
  const make = (target, name) => fs.symlinkSync(target, path.join(root, name));
  make(path.join('..', '..'), 'x/y/d');
  make('d/../out/secret', 'x/y/e');
  make('d/../out/new', 'x/y/dangling');
  make('x/y/e', 'outer');
  make('x/y/d/x/y/../../../out', 'deep');
  const cage = cjs.createCage(root, { allowSymlinksInsideRoot: true });
  for (const name of ['x/y/e', 'x/y/dangling', 'outer', 'deep']) {
    throwsCode(() => cage.realpathCheck(name), C.SYMLINK_ESCAPE, name);
  }
  assert.equal(cage.realpathCheck('x/y/d/real'), path.join(root, 'real'));
});

test('a path may cross at most 40 symlinks in total', (t) => {
  const made = linkedRoot(t, 'budget');
  if (!made) return;
  const { root } = made;
  fs.symlinkSync('.', path.join(root, 'l0'), 'dir');
  for (let i = 1; i < 8; i += 1) fs.symlinkSync('l' + (i - 1) + '/l' + (i - 1), path.join(root, 'l' + i), 'dir');
  const cage = cjs.createCage(root, { allowSymlinksInsideRoot: true });
  assert.equal(cage.realpathCheck('l2'), root);
  // The system may report its own loop limit first, so either code is right.
  assert.throws(() => cage.realpathCheck('l7'), (error) => [C.LIMIT_EXCEEDED, C.SYMLINK_ESCAPE].includes(error.code));
});
