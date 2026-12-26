'use strict';

const { CODE, PathCageError, validateArchiveEntry } = require('../../src/core.cjs');

const types = new Map([
  ['file', 'file'], ['0', 'file'], ['\0', 'file'],
  ['directory', 'directory'], ['5', 'directory'],
  ['symlink', 'symlink'], ['2', 'symlink'],
  ['hardlink', 'hardlink'], ['link', 'hardlink'], ['1', 'hardlink']
]);

// The reader supplies decoded metadata for a single logical tar entry.
function validateTarEntry(header, options) {
  const type = types.get(header?.type);
  if (!type || typeof header !== 'object' || Array.isArray(header)) {
    throw new PathCageError(CODE.ARCHIVE_TYPE, 'unsupported tar entry type', header);
  }
  const { name, longname = name, linkname, longlink = linkname, size } = header;
  const pax = header.pax ?? {};
  if (typeof pax !== 'object' || Array.isArray(pax)) {
    throw new PathCageError(CODE.ARCHIVE_TYPE, 'expected a PAX metadata object', header);
  }

  // Only absent overrides fall back. Invalid paths must reach the validator.
  const { path = longname, linkpath = longlink } = pax;
  return validateArchiveEntry({ path, type, size, linkTarget: linkpath }, options);
}

module.exports = { validateTarEntry };
