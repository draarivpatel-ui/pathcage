import test from 'node:test';
import assert from 'node:assert/strict';
import { cjs, throwsCode } from './helpers.mjs';

const C = cjs.CODE;
const guard = () => cjs.createArchiveGuard({ allowSymlinks: true, allowHardlinks: true });
const symlink = { path: 'd/e/l', type: 'symlink', linkTarget: '../../x' };

// link(2) on Linux does not follow a symlink, so the hardlink is a second copy
// of it. "../../x" is inside the root at d/e/l and outside the root at h.
test('a hardlink to a symlink entry is rejected', () => {
  const archive = guard();
  archive.validate(symlink);
  throwsCode(() => archive.validate({ path: 'h', type: 'hardlink', linkTarget: 'd/e/l' }), C.ARCHIVE_LINK);
  throwsCode(() => archive.validate({ path: 'h', type: 'hardlink', linkTarget: './D/E/L' }), C.ARCHIVE_LINK);
});

test('a hardlink through a symlink entry is rejected', () => {
  const archive = guard();
  archive.validate(symlink);
  throwsCode(() => archive.validate({ path: 'h', type: 'hardlink', linkTarget: 'd/e/l/file' }), C.ARCHIVE_LINK);
});

test('a symlink entry at or above an earlier hardlink target is rejected', () => {
  for (const linkTarget of ['d/e/l', 'd/e/l/file']) {
    const archive = guard();
    archive.validate({ path: 'h', type: 'hardlink', linkTarget });
    throwsCode(() => archive.validate(symlink), C.ARCHIVE_LINK, linkTarget);
  }
});

test('a hardlink to an ordinary entry next to a symlink still passes', () => {
  const archive = guard();
  archive.validate({ path: 'file.txt', type: 'file', size: 1 });
  archive.validate(symlink);
  archive.validate({ path: 'copy.txt', type: 'hardlink', linkTarget: 'file.txt' });
  archive.validate({ path: 'other', type: 'hardlink', linkTarget: 'd/e/lx' });
});

// A target that climbs after descending can end somewhere else entirely when
// symlinks are allowed: the descended part may be a symlink, and the kernel
// climbs from wherever that link points. It is refused in any entry order,
// before any symlink entry has been seen.
test('a hardlink target that climbs after descending is refused in any order', () => {
  for (const linkTarget of ['a/../s', 'd/e/l/..', 'a/./../s']) {
    const hardlinkFirst = guard();
    throwsCode(
      () => hardlinkFirst.validate({ path: 'h', type: 'hardlink', linkTarget }),
      C.ARCHIVE_LINK,
      linkTarget
    );
    const symlinksFirst = guard();
    symlinksFirst.validate({ path: 'a', type: 'symlink', linkTarget: 'x/y' });
    throwsCode(
      () => symlinksFirst.validate({ path: 'h', type: 'hardlink', linkTarget }),
      C.ARCHIVE_LINK,
      linkTarget
    );
  }
});

test('the reviewed deferred-hardlink chain is refused in both orders', () => {
  const directories = [
    { path: 'x', type: 'directory' },
    { path: 'x/y', type: 'directory' },
    { path: 'outside', type: 'directory' }
  ];
  const links = [
    { path: 'a', type: 'symlink', linkTarget: 'x/y' },
    { path: 'x/s', type: 'symlink', linkTarget: '../outside' }
  ];
  const hardlink = { path: 'h', type: 'hardlink', linkTarget: 'a/../s' };
  const hardlinkFirst = guard();
  for (const entry of directories) hardlinkFirst.validate(entry);
  throwsCode(() => hardlinkFirst.validate(hardlink), C.ARCHIVE_LINK);
  const symlinksFirst = guard();
  for (const entry of directories) symlinksFirst.validate(entry);
  for (const entry of links) symlinksFirst.validate(entry);
  throwsCode(() => symlinksFirst.validate(hardlink), C.ARCHIVE_LINK);
});

// The same divergence applies to entry paths: d/a/../evil.txt lexically folds
// to d/evil.txt, but really it climbs from wherever the symlink d/a points.
test('an entry path that climbs after descending is refused when symlinks are allowed', () => {
  const entryFirst = guard();
  throwsCode(
    () => entryFirst.validate({ path: 'd/a/../evil.txt', type: 'file', size: 1 }),
    C.ARCHIVE_LINK
  );
  const symlinkFirst = guard();
  symlinkFirst.validate({ path: 'd/a', type: 'symlink', linkTarget: '..' });
  throwsCode(
    () => symlinkFirst.validate({ path: 'd/a/../evil.txt', type: 'file', size: 1 }),
    C.ARCHIVE_LINK
  );
  const symlinkEntry = guard();
  throwsCode(
    () => symlinkEntry.validate({ path: 'h/c/../c', type: 'symlink', linkTarget: '../.' }),
    C.ARCHIVE_LINK
  );
});

test('archives without symlinks keep climbing targets and entry paths', () => {
  const archive = cjs.createArchiveGuard({ allowHardlinks: true });
  archive.validate({ path: 'a/../file.txt', type: 'file', size: 1 });
  assert.equal(
    archive.validate({ path: 'copy.txt', type: 'hardlink', linkTarget: 'a/../file.txt' }).linkTarget,
    '/file.txt'
  );
});
