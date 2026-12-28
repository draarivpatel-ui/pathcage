# pathcage

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/draarivpatel-ui/pathcage/badge)](https://scorecard.dev/viewer/?uri=github.com/draarivpatel-ui/pathcage)

pathcage checks file paths that come from users, archives or tools before your Node.js code touches the disk. It rejects paths that would leave the folder you chose, including through symlinks, and it has no runtime dependencies.

## Install

```sh
npm install pathcage
```

Node 18 or newer. Works with `import` and `require`, with TypeScript declarations for both.

## Example

```js
import { createCage, sanitizeFilename } from 'pathcage';

const cage = createCage('/srv/app/uploads');

console.log(cage.resolve('reports/q3.pdf'));
console.log(sanitizeFilename('../../CON.txt'));

for (const input of ['../../etc/passwd', '/etc/passwd', 'C:\\Windows\\win.ini', 'photo.jpg:hidden']) {
  try {
    cage.resolve(input);
  } catch (error) {
    console.log(input, '->', error.code);
  }
}
```

Output on Linux:

```text
/srv/app/uploads/reports/q3.pdf
_CON.txt
../../etc/passwd -> ERR_PATHCAGE_TRAVERSAL
/etc/passwd -> ERR_PATHCAGE_ABSOLUTE_PATH
C:\Windows\win.ini -> ERR_PATHCAGE_WINDOWS_DRIVE
photo.jpg:hidden -> ERR_PATHCAGE_ALTERNATE_DATA_STREAM
```

`resolve()` only looks at the text of the path. If files or links may already exist in the folder, use `assertInside()`, which also checks every symlink on disk. With CommonJS, use `const { createCage } = require('pathcage')`.

## Limits

- It checks paths. It does not open files, create folders or extract archives. Always use the path it returns, not the original input.
- `resolve()` and `resolveSafePath()` do not look at the disk, so they cannot see a symlink. `assertInside()` and `realpathCheck()` do.
- If someone else can change the folder between the check and your file operation, the check can be out of date. Use operating system isolation for that.
- Archive limits are checked against the sizes you pass in. An archive can lie about them, so your extractor still has to count the bytes it writes.
- Percent-encoded input is only decoded and checked when you set `decodeCheck: true` (archive checks do it by default).
- The rules are strict on every platform. Names that are fine on Linux but not on Windows, such as `a:b.txt` or `aux.c`, are rejected.
- It does not decide who may read a file.

## Core API

### `resolveSafePath(input, options)`

Returns an absolute path built from `options.root` and the relative `input`. Throws `PathCageError` on any violation.

```js
resolveSafePath('reports/q3.pdf', { root: '/srv/app/uploads' });
// => '/srv/app/uploads/reports/q3.pdf'

resolveSafePath('../../etc/passwd', { root: '/srv/app/uploads' });
// throws ERR_PATHCAGE_TRAVERSAL
```

Options:

| Option | Default | Meaning |
| --- | --- | --- |
| `root` | required | Absolute root directory. |
| `decodeCheck` | `false` | Decode up to eight percent-encoded layers and reject encoded traversal, separators, streams, invalid UTF-8 escapes and anything still encoded after that. |
| `maxPathLength` | `4096` | Reject inputs longer than this. |

### `assertSafePath(input, options)`

Alias of `resolveSafePath`.

### `sanitizeFilename(input, options?)`

Reduces arbitrary text to a single flat filename safe on POSIX and Windows. Removes separators, control characters, bidirectional overrides, trailing dots and spaces, and neutralizes reserved device names. The input is compatibility normalized (NFKC) first, so a fullwidth slash can never become a separator after the call, and the fallback value is scrubbed exactly like the input.

```js
sanitizeFilename('../../CON.txt');        // => '_CON.txt'
sanitizeFilename('a/b/report?.txt');      // => 'report_.txt'
sanitizeFilename('file.txt:hidden');      // => 'file.txt_hidden'
sanitizeFilename('', { fallback: 'CON' });// => '_CON'
```

Options: `replacement` (default `'_'`), `fallback`, `maxLength` (default `255` characters; for limits up to 255 the name is also kept within 255 UTF-8 bytes, the usual filesystem limit), `decodeCheck`, `maxPathLength` (default `4096`). The replacement must be a single character, and both its literal and NFKC forms are checked for separators, controls, Windows-invalid characters, whitespace and dots. The final filename is checked in both literal and NFKC forms, including reserved Windows device names.

### `validateArchiveEntry(entry, options?)`

Validates one archive entry before extraction. Accepts a path string or an object:

```js
{
  path: 'docs/readme.md',
  type: 'file' | 'directory' | 'symlink' | 'hardlink',
  size: 1048576,
  compressedSize: 32768,
  linkTarget: '../README.md'
}
```

Rejects absolute paths, parent traversal, encoded traversal, backslashes, drive letters, UNC paths, device names, null bytes, link entries pointing outside the archive, entries over `maxFileSize`, totals over `maxTotalSize`, counts over `maxFiles`, compression ratios over `maxCompressionRatio`, and collisions that are visible to case-insensitive or normalization-insensitive filesystems. Sizes must be non-negative safe integers, compressed sizes of zero on non-empty entries are treated as bombs, link targets are length capped, and trailing slashes are folded so `dir` and `dir/` collide.

Symlink entries are rejected unless you set `allowSymlinks: true`, and hardlink entries unless you set `allowHardlinks: true`. The default limits are `maxFiles` 10000, `maxFileSize` 10 MiB, `maxTotalSize` 100 MiB and `maxCompressionRatio` 100.

What is refused, plainly:

- A symlink target may not point outside the archive root, and may not climb after descending: `dir/../x` is refused for symlinks because the kernel climbs from wherever `dir` points.
- A hardlink may not name a symlink entry or pass through one, in either entry order. On systems where `link(2)` does not follow symlinks, a hardlink to a symlink is a second copy of that symlink, and its relative target then starts in a different directory.
- When `allowSymlinks: true` is set, an entry path or a hardlink target that climbs after descending is refused in any entry order, even before any symlink entry has been seen, because a later symlink could redirect the descended part. Archives that allow only hardlinks keep targets and entry paths such as `a/../file.txt`, which cannot diverge without symlinks.
- `reset()` forgets every recorded entry, symlink and hardlink target, so the guard validates a fresh archive afterwards.

The archive checks `decodeCheck` and `caseInsensitive` are on by default. Only the literal `false` turns them off; any other value, including `0`, `1`, `'true'` or `null`, leaves them on.

### `validateTarEntry(header, options?)`

Pass the decoded metadata for one logical tar entry, including its effective
uncompressed `size` in bytes. The adapter delegates to `validateArchiveEntry`
and accepts the same options and shared collision state.

```js
import { validateTarEntry } from 'pathcage';

const entry = validateTarEntry({
  name: 'short.txt',
  type: 'file',
  size: 42,
  pax: { path: 'docs/notes.txt' }
});
// entry.path is 'docs/notes.txt'
```

The supported types are `file` (flag `0` or NUL), `directory` (`5`), `symlink`
(`2`), and `hardlink` (`link` or `1`). Use string flags. PAX `path` and
`linkpath` take precedence over GNU `longname` and `longlink`, then the base
`name` and `linkname`. Links remain disabled by default. Use the validated
path for extraction and make sure your reader uses the same metadata precedence.

Pass the same `state` object to every call of one archive. Without it there are
no collision checks and no total limits.

```js
const state = { seen: new Set(), files: 0, totalSize: 0 };
for (const header of headers) validateTarEntry(header, { state });
```

A `size` in the PAX data is not read, so give the effective size in `size`.
`null` in `longname`, `longlink` or a PAX name is refused; leave the field out
instead.

### `createArchiveGuard(options?)`

Stateful wrapper around `validateArchiveEntry` that tracks cumulative limits and collisions across an entire archive.

```js
import { createArchiveGuard } from 'pathcage';

const guard = createArchiveGuard({
  maxFiles: 10000,
  maxFileSize: 10 * 1024 * 1024,
  maxTotalSize: 100 * 1024 * 1024,
  maxCompressionRatio: 100
});

for (const entry of archiveEntries) {
  const validated = guard.validate(entry);
  await extract(validated.path, entry);
}
```

Methods: `validate(entry)`, `validateBatch(entries)`, `stats()`, `reset()`.

### `createCage(rootDir, options?)`

Creates a cage bound to a root directory. Methods:

- `resolve(input)` lexically resolve an input underneath the root.
- `realpathCheck(candidate)` resolve and verify every existing path component and symlink hop. Absolute and relative candidates are held to the same name rules and symlink policy. When symlinks are allowed, one check follows at most 40 of them; the 41st fails with `LIMIT_EXCEEDED`. macOS follows only 32 links itself, so a longer chain can already fail there with `SYMLINK_ESCAPE`.
- `assertInside(candidate)` alias of `realpathCheck`.
- `validateBatch(inputs)` resolve a batch and reject duplicates or case-insensitive and Unicode-normalization collisions.

Options:

| Option | Default | Meaning |
| --- | --- | --- |
| `noSymlinks` | `true` | Reject every symlink component. |
| `allowSymlinksInsideRoot` | `false` | When true, allow symlinks whose resolved target stays inside the root, also when `noSymlinks` is true. |
| `caseInsensitive` | `true` | Detect colliding paths in `validateBatch`. |
| `decodeCheck` | `false` | Same as in `resolveSafePath`. |
| `maxPathLength` | `4096` | Same as in `resolveSafePath`. |
| `mustExist` | `false` | Fail at creation if the root does not exist. |

Every method also takes these options as a last argument, except `mustExist`. They apply to that call only.

### `PathCageError`

Every rejection throws a `PathCageError` with:

- `code`: a stable `ERR_PATHCAGE_*` string.
- `reason`: human-readable explanation.
- `input`: the original value that was rejected.
- `toJSON()`: serializable `{ name, code, reason, input }`, plus `conflictsWith` on duplicate path errors from `validateBatch`, naming the first input the offending value collided with.

## Framework examples

### Express static file route

```js
import express from 'express';
import { createCage } from 'pathcage';

const app = express();
const cage = createCage('/srv/app/public', { noSymlinks: true });

app.get('/files/*name', async (req, res) => {
  try {
    const file = cage.realpathCheck(req.params.name.join('/'));
    res.sendFile(file);
  } catch (error) {
    if (error.name === 'PathCageError') return res.status(400).json(error.toJSON());
    throw error;
  }
});
```

### Fastify upload

```js
import { writeFile } from 'node:fs/promises';
import Fastify from 'fastify';
import { createCage, sanitizeFilename } from 'pathcage';

const app = Fastify();
const cage = createCage('/srv/app/uploads');

app.post('/upload', async (request, reply) => {
  const name = sanitizeFilename(request.body.name);
  const destination = cage.resolve(name);
  await writeFile(destination, request.body.bytes);
  return { ok: true };
});
```

### tar-stream

tar-stream calls a hard link `link`, so the type names need a small map. Links are rejected unless you allow them.

```js
import { createArchiveGuard } from 'pathcage';
import tar from 'tar-stream';

const types = { file: 'file', directory: 'directory', symlink: 'symlink', link: 'hardlink' };
const guard = createArchiveGuard({ maxTotalSize: 50 * 1024 * 1024 });
const extract = tar.extract();
input.pipe(extract);

for await (const entry of extract) {
  const { name, type, size, linkname } = entry.header;
  const safe = guard.validate({ path: name, type: types[type], size, linkTarget: linkname ?? undefined });
  console.log('safe to write', safe.path);
  entry.resume(); // read or skip the data
}
```

A tar header has no compressed size, so the compression ratio is not checked here. The size limits still are.

### unzipper

Open the zip through its directory. The streaming `Parse()` entries do not carry the sizes in the same place, and without sizes no limit can work.

```js
import { createArchiveGuard } from 'pathcage';
import unzipper from 'unzipper';

const guard = createArchiveGuard();
const zip = await unzipper.Open.file('upload.zip');

for (const file of zip.files) {
  const safe = guard.validate({
    path: file.path,
    type: file.type === 'Directory' ? 'directory' : 'file',
    size: file.uncompressedSize,
    compressedSize: file.compressedSize
  });
  console.log('safe to write', safe.path);
}
```

### MCP filesystem tool

```js
import fs from 'node:fs';
import { createCage } from 'pathcage';

const cage = createCage(process.env.WORKSPACE_ROOT, {
  allowSymlinksInsideRoot: false,
  caseInsensitive: true
});

function readTool(args) {
  const absolute = cage.assertInside(args.path);
  return fs.readFileSync(absolute, 'utf8');
}
```

## Threat model

`pathcage` defends against:

- Classic and encoded traversal: `../`, `..\`, mixed slashes, `%2e%2e%2f`, up to eight encoding layers (anything deeper is rejected), and malformed percent escapes that would otherwise hide an encoded traversal. The encoded forms need `decodeCheck: true`.
- Absolute path injection and prefix confusion: `/app/uploads-evil` is not a child of `/app/uploads`.
- Null bytes, control characters, bidirectional overrides and isolates, trailing dots and spaces.
- Compatibility lookalikes that become separators, parent segments, device names or streams under Unicode NFKC normalization (for example fullwidth slashes and dots). Arbitrary homoglyphs that do not normalize into separators are not separators for any filesystem.
- Windows drive letters, drive-relative paths, UNC paths, extended-length prefixes (`\\?\`, `\\.\`), alternate data streams and reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1` to `COM9`, `LPT1` to `LPT9`, `CONIN$`, `CONOUT$`).
- Real symlink escapes, including chained symlinks, absolute targets, directory symlinks, dangling links, links reached through a nonexistent tail, sibling-prefix escapes and symlink loops.
- Zip-slip and tar-slip entries, link entries escaping the archive, decompression bombs, unsafe integer sizes and collisions that case-insensitive or normalization-insensitive filesystems would merge.

## Security

See [SECURITY.md](SECURITY.md) for supported versions and responsible disclosure.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [GOOD_FIRST_ISSUES.md](GOOD_FIRST_ISSUES.md).

## License

MIT. See [LICENSE](LICENSE).
