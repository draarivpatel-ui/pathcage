import test from 'node:test';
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
