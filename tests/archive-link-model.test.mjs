import test from 'node:test';
import assert from 'node:assert/strict';
import { cjs, esm, throwsCode } from './helpers.mjs';

const C = cjs.CODE;

/*
 * Model check for the archive link guard. Accepted archives are extracted
 * into a virtual file tree with deferred hardlinks: directories first, then
 * symlinks, then hardlinks, then files, using raw archive names like a real
 * extractor. A hardlink is created with link(2) no-follow semantics, so a
 * hardlink to a symlink copies the symlink and its relative text then starts
 * in a different directory. Nothing an accepted archive puts in the tree may
 * end outside the root.
 */

function dirNode() {
  return { kind: 'dir', children: new Map() };
}

function lookup(root, pos) {
  let node = root;
  for (const seg of pos) {
    if (node.kind !== 'dir') return null;
    node = node.children.get(seg);
    if (!node) return null;
  }
  return node;
}

// Resolve segs from startPos. followFinal false stops at a final symlink.
// Returns { pos } or { outside: true } or { error: code }.
function resolveWalk(root, startPos, segs, followFinal, hops) {
  let pos = startPos.slice();
  for (let i = 0; i < segs.length; i++) {
    const seg = segs[i];
    if (seg === '' || seg === '.') continue;
    if (seg === '..') {
      if (pos.length === 0) return { outside: true };
      pos.pop();
      continue;
    }
    const parent = lookup(root, pos);
    if (!parent) return { error: 'ENOENT' };
    if (parent.kind !== 'dir') return { error: 'ENOTDIR' };
    const child = parent.children.get(seg);
    const isFinal = i === segs.length - 1;
    if (!child) return { error: 'ENOENT' };
    if (child.kind === 'symlink' && (!isFinal || followFinal)) {
      hops.count += 1;
      if (hops.count > 40) return { error: 'ELOOP' };
      const r = resolveWalk(root, pos, child.text.split('/'), true, hops);
      if (r.outside) return { outside: true };
      if (r.error) return r;
      pos = r.pos;
      continue;
    }
    pos = pos.concat(seg);
  }
  return { pos };
}

// mkdir -p semantics: missing components become directories, symlinks in
// existing components are followed.
function ensureDir(root, segs, hops) {
  let pos = [];
  for (const seg of segs) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') {
      if (pos.length === 0) return { outside: true };
      pos.pop();
      continue;
    }
    const parent = lookup(root, pos);
    if (!parent) return { error: 'ENOENT' };
    if (parent.kind !== 'dir') return { error: 'ENOTDIR' };
    let child = parent.children.get(seg);
    if (!child) {
      child = dirNode();
      parent.children.set(seg, child);
      pos = pos.concat(seg);
      continue;
    }
    if (child.kind === 'symlink') {
      hops.count += 1;
      if (hops.count > 40) return { error: 'ELOOP' };
      const r = resolveWalk(root, pos, child.text.split('/'), true, hops);
      if (r.outside) return { outside: true };
      if (r.error) return r;
      pos = r.pos;
      continue;
    }
    if (child.kind !== 'dir') return { error: 'ENOTDIR' };
    pos = pos.concat(seg);
  }
  return { pos };
}

function dirnameSegs(segs) {
  const out = [];
  for (const s of segs) {
    if (s === '' || s === '.') continue;
    if (s === '..') {
      out.pop();
      continue;
    }
    out.push(s);
  }
  out.pop();
  return out;
}

function lastSeg(segs) {
  const clean = segs.filter((s) => s !== '' && s !== '.');
  return clean[clean.length - 1];
}

// Simulate deferred extraction. Returns the list of entries that ended
// outside the root.
function simulate(entries) {
  const root = dirNode();
  const escapes = [];
  const note = (where, r, entry) => {
    if (r.outside) escapes.push({ where, path: entry.path });
  };
  for (const e of entries) {
    if (e.type !== 'directory') continue;
    note('mkdir', ensureDir(root, e.path.split('/'), { count: 0 }), e);
  }
  for (const e of entries) {
    if (e.type !== 'symlink') continue;
    const segs = e.path.split('/');
    const parent = ensureDir(root, dirnameSegs(segs), { count: 0 });
    if (parent.outside) {
      escapes.push({ where: 'symlink-parent', path: e.path });
      continue;
    }
    if (parent.error) continue;
    const parentNode = lookup(root, parent.pos);
    if (!parentNode || parentNode.kind !== 'dir') continue;
    const name = lastSeg(segs);
    if (parentNode.children.has(name)) continue;
    parentNode.children.set(name, { kind: 'symlink', text: e.linkTarget });
  }
  for (const e of entries) {
    if (e.type !== 'hardlink') continue;
    const src = resolveWalk(root, [], e.linkTarget.split('/'), false, { count: 0 });
    if (src.outside) {
      escapes.push({ where: 'hardlink-source', path: e.path });
      continue;
    }
    if (src.error) continue;
    const srcNode = lookup(root, src.pos);
    if (!srcNode || srcNode.kind === 'dir') continue;
    const segs = e.path.split('/');
    const parent = ensureDir(root, dirnameSegs(segs), { count: 0 });
    if (parent.outside) {
      escapes.push({ where: 'hardlink-parent', path: e.path });
      continue;
    }
    if (parent.error) continue;
    const parentNode = lookup(root, parent.pos);
    if (!parentNode || parentNode.kind !== 'dir') continue;
    const name = lastSeg(segs);
    if (parentNode.children.has(name)) continue;
    if (srcNode.kind === 'symlink') {
      // link(2) does not follow the final symlink: the hardlink is a second
      // copy of it, and its relative text now starts in another directory.
      parentNode.children.set(name, { kind: 'symlink', text: srcNode.text });
    } else {
      parentNode.children.set(name, { kind: 'file' });
    }
  }
  for (const e of entries) {
    if (e.type !== 'file') continue;
    note('file-write', resolveWalk(root, [], e.path.split('/'), true, { count: 0 }), e);
  }
  for (const e of entries) {
    note('final', resolveWalk(root, [], e.path.split('/'), true, { count: 0 }), e);
  }
  return escapes;
}

function mulberry32(seed) {
  let a = seed >>> 0;
  return function () {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const NAMES = ['a', 'b', 'c', 'd', 'e', 'x', 'y', 's', 'h', 'p', 'q', 'f'];
const FILES = ['file.txt', 'evil.txt', 'readme.md', 'data.bin'];

// Random archives whose link targets often name earlier link entries, so
// chains of up to maxChain links form.
function generate(rand, maxChain) {
  const entries = [];
  const linkPaths = [];
  const count = 1 + Math.floor(rand() * 8);
  for (let i = 0; i < count; i++) {
    const roll = rand();
    let type;
    if (roll < 0.3) type = 'file';
    else if (roll < 0.5) type = 'directory';
    else if (roll < 0.75) type = 'symlink';
    else type = 'hardlink';
    const depth = 1 + Math.floor(rand() * 3);
    const segs = [];
    for (let d = 0; d < depth; d++) {
      segs.push(
        rand() < 0.75
          ? NAMES[Math.floor(rand() * NAMES.length)]
          : FILES[Math.floor(rand() * FILES.length)]
      );
    }
    if (rand() < 0.3 && segs.length > 1) {
      const at = 1 + Math.floor(rand() * (segs.length - 1));
      segs.splice(at, 0, rand() < 0.7 ? '..' : '.');
    }
    if (rand() < 0.1) segs.unshift('..');
    const path = segs.join('/');
    const entry = { path, type };
    if (type === 'file') entry.size = 1;
    if (type === 'symlink' || type === 'hardlink') {
      const chainable = linkPaths.filter((l) => l.depth < maxChain);
      if (chainable.length > 0 && rand() < 0.6) {
        const base = chainable[Math.floor(rand() * chainable.length)];
        const parts = [];
        for (let d = 0; d < Math.floor(rand() * 3); d++) parts.push('..');
        parts.push(base.path);
        for (let d = 0; d < Math.floor(rand() * 3); d++) {
          parts.push(rand() < 0.5 ? '..' : NAMES[Math.floor(rand() * NAMES.length)]);
        }
        entry.linkTarget = parts.join('/');
        linkPaths.push({ path, depth: base.depth + 1 });
      } else {
        const tSegs = [];
        for (let d = 0; d < Math.floor(rand() * 4); d++) {
          const r2 = rand();
          if (r2 < 0.35) tSegs.push('..');
          else if (r2 < 0.45) tSegs.push('.');
          else tSegs.push(NAMES[Math.floor(rand() * NAMES.length)]);
        }
        entry.linkTarget = tSegs.join('/') || NAMES[Math.floor(rand() * NAMES.length)];
        linkPaths.push({ path, depth: 1 });
      }
    }
    entries.push(entry);
  }
  return entries;
}

function acceptsAll(api, entries, options) {
  const guard = api.createArchiveGuard(options);
  try {
    for (const e of entries) guard.validate(e);
    return true;
  } catch {
    return false;
  }
}

const ATTACKS = [
  [
    'deferred hardlink chain, hardlink first',
    [
      { path: 'x', type: 'directory' },
      { path: 'x/y', type: 'directory' },
      { path: 'outside', type: 'directory' },
      { path: 'h', type: 'hardlink', linkTarget: 'a/../s' },
      { path: 'a', type: 'symlink', linkTarget: 'x/y' },
      { path: 'x/s', type: 'symlink', linkTarget: '../outside' },
      { path: 'h/evil.txt', type: 'file', size: 1 }
    ]
  ],
  [
    'deferred hardlink chain, symlinks first',
    [
      { path: 'x', type: 'directory' },
      { path: 'x/y', type: 'directory' },
      { path: 'a', type: 'symlink', linkTarget: 'x/y' },
      { path: 'x/s', type: 'symlink', linkTarget: '../outside' },
      { path: 'h', type: 'hardlink', linkTarget: 'a/../s' },
      { path: 'h/evil.txt', type: 'file', size: 1 }
    ]
  ],
  [
    'hardlink target climbing after descending',
    [
      { path: 'h', type: 'hardlink', linkTarget: 'd/e/l/..' },
      { path: 'd/e/l', type: 'symlink', linkTarget: '../../x' },
      { path: 'h/evil.txt', type: 'file', size: 1 }
    ]
  ],
  [
    'entry path climbing through a symlink',
    [
      { path: 'd/a', type: 'symlink', linkTarget: '..' },
      { path: 'd/a/../evil.txt', type: 'file', size: 1 }
    ]
  ],
  [
    'entry path climbing through a root symlink',
    [
      { path: 'a', type: 'symlink', linkTarget: '.' },
      { path: 'a/../evil.txt', type: 'file', size: 1 }
    ]
  ],
  [
    'symlink entry path climbing after descending',
    [
      { path: 'h/c/../c', type: 'symlink', linkTarget: '../.' },
      { path: 'h/c/evil.txt', type: 'file', size: 1 }
    ]
  ]
];

test('model: known link escape chains are refused', () => {
  for (const [name, entries] of ATTACKS) {
    for (const api of [cjs, esm]) {
      assert.equal(
        acceptsAll(api, entries, { allowSymlinks: true, allowHardlinks: true }),
        false,
        name
      );
    }
  }
});

test('model: nothing accepted ends outside the root', () => {
  const optionsList = [
    { allowSymlinks: true, allowHardlinks: true },
    { allowSymlinks: true, allowHardlinks: true, caseInsensitive: false }
  ];
  let accepted = 0;
  let withChains = 0;
  const iterations = 4000;
  for (let it = 0; it < iterations; it++) {
    const rand = mulberry32(1 + it * 2654435761);
    const entries = generate(rand, 4);
    const options = optionsList[it % optionsList.length];
    if (!acceptsAll(cjs, entries, options)) continue;
    accepted += 1;
    const linkCount = entries.filter(
      (e) => e.type === 'symlink' || e.type === 'hardlink'
    ).length;
    if (linkCount >= 3) withChains += 1;
    const escapes = simulate(entries);
    assert.deepEqual(escapes, [], 'escape in ' + JSON.stringify(entries));
    // ESM and CJS share src/core.cjs, so both must agree on acceptance.
    assert.equal(acceptsAll(esm, entries, options), true);
  }
  // Hardlink-only archives: no symlink can exist, climbing targets stay legal.
  for (let it = 0; it < iterations / 2; it++) {
    const rand = mulberry32(999983 + it * 2654435761);
    const entries = generate(rand, 4).filter((e) => e.type !== 'symlink');
    if (!acceptsAll(cjs, entries, { allowHardlinks: true })) continue;
    accepted += 1;
    const escapes = simulate(entries);
    assert.deepEqual(escapes, [], 'escape in ' + JSON.stringify(entries));
  }
  assert.ok(accepted > 1000, 'expected many accepted archives, got ' + accepted);
  assert.ok(withChains > 10, 'expected accepted link chains, got ' + withChains);
});
