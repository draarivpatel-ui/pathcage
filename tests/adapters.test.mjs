import test from 'node:test';
import assert from 'node:assert/strict';
import { cjs, esm, throwsCode } from './helpers.mjs';

const { validateTarEntry, CODE } = esm;
const file = { name: 'memo.txt', type: 'file', size: 12 };

test('tar: both module systems expose the same adapter', () => {
  assert.equal(typeof validateTarEntry, 'function');
  assert.equal(cjs.validateTarEntry, validateTarEntry);
  assert.equal(esm.default.validateTarEntry, validateTarEntry);
});

test('tar: a regular file uses the archive validator and its size limits', () => {
  assert.deepEqual(validateTarEntry(file), esm.validateArchiveEntry({ path: file.name, size: 12 }));
  throwsCode(() => validateTarEntry(file, { maxFileSize: 11 }), CODE.ARCHIVE_LIMIT);
});

test('tar: directory flags and names yield the same directory', () => {
  for (const type of ['directory', '5']) {
    const result = validateTarEntry({ name: 'notes/', type, size: 0 });
    assert.equal(result.path, 'notes');
    assert.equal(result.type, 'directory');
  }
});

test('tar: GNU longname overrides the short name', () => {
  const longname = 'notes/'.repeat(20) + 'memo.txt';
  assert.equal(validateTarEntry({ ...file, longname }).path, longname);
});

test('tar: PAX path takes precedence and an empty path cannot fall back', () => {
  const extended = { ...file, longname: 'other', pax: { path: 'notes/new.txt' } };
  assert.equal(validateTarEntry(extended).path, 'notes/new.txt');
  throwsCode(() => validateTarEntry({ ...file, pax: { path: '' } }), CODE.ARCHIVE_PATH);
});

test('tar: reject an invalid extended path even with a valid short name', () => {
  for (const override of [{ longname: '../outside' }, { pax: { path: '../outside' } }]) {
    throwsCode(() => validateTarEntry({ ...file, ...override }), CODE.TRAVERSAL);
  }
});

test('tar: symlinks are opt-in and relative to the containing directory', () => {
  const header = { name: 'notes/ref', type: 'symlink', linkname: 'memo.txt' };
  throwsCode(() => validateTarEntry(header), CODE.ARCHIVE_LINK);
  const result = validateTarEntry(header, { allowSymlinks: true });
  assert.equal(result.linkTarget, '/notes/memo.txt');
});

test('tar: hardlinks are opt-in and relative to the archive root', () => {
  const header = { name: 'notes/ref', type: 'link', linkname: 'memo.txt' };
  throwsCode(() => validateTarEntry(header), CODE.ARCHIVE_LINK);
  const result = validateTarEntry(header, { allowHardlinks: true });
  assert.equal(result.type, 'hardlink');
  assert.equal(result.linkTarget, '/memo.txt');
});

test('tar: neither link kind may leave the archive', () => {
  const options = { allowSymlinks: true, allowHardlinks: true };
  for (const type of ['1', '2', 'hardlink', 'symlink']) {
    const header = { name: 'ref', type, linkname: '../outside' };
    throwsCode(() => validateTarEntry(header, options), CODE.ARCHIVE_LINK);
    const pax = { linkpath: '../outside' };
    throwsCode(() => validateTarEntry({ ...header, linkname: 'memo', pax }, options), CODE.ARCHIVE_LINK);
  }
});

test('tar: effective names participate in archive-wide collision checks', () => {
  const state = { seen: new Set(), files: 0, totalSize: 0 };
  validateTarEntry(file, { state });
  const duplicate = { name: 'second', type: '0', pax: { path: file.name } };
  throwsCode(() => validateTarEntry(duplicate, { state }), CODE.ARCHIVE_COLLISION);
  assert.equal(state.files, 1);
});

test('tar: null PAX metadata leaves a GNU link target in effect', () => {
  const header = { name: 'ref', type: '2', linkname: 'short', longlink: 'notes/memo', pax: null };
  const result = cjs.validateTarEntry(header, { allowSymlinks: true });
  assert.equal(result.linkTarget, '/notes/memo');
});

test('tar: reject malformed PAX metadata', () => {
  for (const pax of [[], 'path', 42]) {
    throwsCode(() => validateTarEntry({ ...file, pax }), CODE.ARCHIVE_TYPE);
  }
});

test('tar: reject unsupported headers and special file types', () => {
  for (const header of [null, [], 'memo.txt', { ...file, type: 'fifo' }, { ...file, type: 'x' }]) {
    throwsCode(() => validateTarEntry(header), CODE.ARCHIVE_TYPE);
  }
});
