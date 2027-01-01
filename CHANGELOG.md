# Changelog

## 1.3.0

### Added

- Duplicate path errors now name the first conflicting input in `conflictsWith`, including in the serializable `toJSON()` form. Contributed by @Ibeuk in #18.

## 1.2.0 (2026-12-26)

### Added

- `validateTarEntry()` checks decoded tar metadata, including PAX and GNU name overrides, with the same path, link, size and collision limits as `validateArchiveEntry()`. Added by @jeremyjpj0916 in #15.
- `sanitizeFilename()` accepts one supplementary Unicode character, such as an emoji, as a safe filename replacement.

### Fixed

- A bundler that sets both the `import` and the `require` condition gets the ES module again. TypeScript users of `require` keep their own declarations.

## 1.1.1 (2026-12-24)

### Fixed

- With `allowSymlinks` and `allowHardlinks` turned on, a hardlink may no longer name a symlink or pass through one, in any order of the entries. A path that goes down and up again, such as `d/a/../x`, is refused when symlinks are allowed.
- `decodeCheck` and `caseInsensitive` stay on unless the literal `false` is passed.
- `reset()` also forgets the hardlinks of the archive before.

## 1.1.0 (2026-12-23)

### Security

- Chains of symlinks are checked as a whole when `allowSymlinks` or `allowSymlinksInsideRoot` is turned on. See GHSA-cvp9-9h35-xgm4. A harmless link such as `lib/../x` is refused too when symlinks are allowed.
- Every entry point applies the same path rules.

### Fixed

- `require()` users get type declarations.
- The README examples were run and corrected.

## 1.0.1 (2026-11-26)

### Fixed

- Added verified GitHub repository, homepage and issue metadata for npm provenance.
- Included Windows drive-absolute symlink containment and cross-platform test glob fixes.

## 1.0.0 (2026-11-26)

### Added

- Initial public release with zero runtime dependencies, a deterministic test suite, security policy and contributor guide.
