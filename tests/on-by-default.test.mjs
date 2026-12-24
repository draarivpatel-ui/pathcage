import test from 'node:test';
import { cjs, throwsCode } from './helpers.mjs';

const C = cjs.CODE;

// As with noSymlinks, only the literal false turns a check off that is on by
// default. A value from an environment variable or JSON must not do it.
for (const value of [1, 'true', null, 0]) {
  test('archive checks stay on for ' + JSON.stringify(value), () => {
    throwsCode(() => cjs.createArchiveGuard({ decodeCheck: value }).validate('%2e%2e%2fevil'), C.ENCODED_TRAVERSAL);
    const guard = cjs.createArchiveGuard({ caseInsensitive: value });
    guard.validate('README');
    throwsCode(() => guard.validate('readme'), C.ARCHIVE_COLLISION);
  });
}

test('the literal false still turns the archive checks off', () => {
  const guard = cjs.createArchiveGuard({ decodeCheck: false, caseInsensitive: false });
  for (const name of ['%2e%2e%2fevil', 'README', 'readme']) guard.validate(name);
});
