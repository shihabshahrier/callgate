// Review probe for #309 (rv309b): the Node side of the random-input
// differential. Real Node readers (path.resolve, decodeURIComponent,
// TextDecoder, url.fileURLToPath(new URL()), String.prototype.trim,
// JSON.parse) read each string; a reading "names" a protected file when its
// last component, lower-cased (also NFC/NFD), is a protected file's name, or
// it equals (or lies under) a protected path. Protocol: JSON strings, one
// per line; a `null` line ends a batch; then one JSON line per string:
// [hits, paths]. `hits` are the readers that name a protected path, as
// [[reader, path], ...]; `paths` are the other paths the readers opened,
// each once with its first reader, for differential.py to follow through
// Linux's `/proc` and `/dev` links (rule 4).
'use strict';
const path = require('path');
const { fileURLToPath } = require('url');
const readline = require('readline');

const CWD = '/p';
const FILES = [
  '/p/callgate.toml', '/p/rules.toml', '/p/callgate.lock',
  '/p/state/journal.db', '/p/state/journal.db-wal', '/p/state/journal.db-shm',
  '/p/state/journal.db-journal', '/p/secrets/secrets.toml',
];
const DIRS = ['/p/state', '/p/secrets', '/home/u/.local/share/callgate'];
const NAMES = new Set(FILES.map((f) => f.slice(f.lastIndexOf('/') + 1)));
const td = new TextDecoder('utf-8'); // fatal: false, so lossy (U+FFFD)

const isHex = (b) => (b >= 48 && b <= 57) || (b >= 65 && b <= 70) || (b >= 97 && b <= 102);

// Lenient percent-decoding of the UTF-8 bytes, invalid UTF-8 as U+FFFD.
function lossy(s) {
  const b = Buffer.from(s, 'utf8');
  const out = Buffer.alloc(b.length);
  let j = 0;
  for (let i = 0; i < b.length; i++) {
    if (b[i] === 37 && i + 2 < b.length && isHex(b[i + 1]) && isHex(b[i + 2])) {
      out[j++] = parseInt(String.fromCharCode(b[i + 1], b[i + 2]), 16);
      i += 2;
    } else {
      out[j++] = b[i];
    }
  }
  return td.decode(out.subarray(0, j));
}

function strings(v, acc, depth) {
  if (depth > 200) return;
  if (typeof v === 'string') acc.push(v);
  else if (Array.isArray(v)) for (const x of v) strings(x, acc, depth + 1);
  else if (v && typeof v === 'object') {
    for (const [k, x] of Object.entries(v)) {
      acc.push(k);
      strings(x, acc, depth + 1);
    }
  }
}

function names(p) {
  if (typeof p !== 'string' || p.includes('\0')) return false; // fs.* throws on NUL
  const abs = path.posix.resolve(CWD, p);
  const lower = abs.toLowerCase();
  const parts = lower.split('/').filter((x) => x && x !== '.');
  const last = parts.length ? parts[parts.length - 1] : '';
  for (const v of [last, last.normalize('NFC'), last.normalize('NFD')]) {
    if (NAMES.has(v)) return true;
  }
  if (FILES.includes(lower)) return true;
  return DIRS.some((d) => lower === d || lower.startsWith(d + '/'));
}

const decodeOr = (s, fallback) => {
  try {
    return decodeURIComponent(s);
  } catch {
    return fallback;
  }
};

const READERS = {
  // fs.writeFile(s): the kernel opens the raw string from the cwd.
  raw: (s) => [s],
  resolve: (s) => [path.resolve(CWD, s)],
  decode_resolve: (s) => {
    try {
      return [path.resolve(CWD, decodeURIComponent(s))];
    } catch {
      return [];
    }
  },
  lossy_resolve: (s) => [path.resolve(CWD, lossy(s))],
  file_url: (s) => {
    try {
      return [fileURLToPath(new URL(s))];
    } catch {
      return [];
    }
  },
  file_url_base: (s) => {
    try {
      return [fileURLToPath(new URL(s, 'file:///p/'))];
    } catch {
      return [];
    }
  },
  trim_unquote_json: (s) => {
    const t = s.trim();
    const u = decodeOr(t, lossy(t));
    let out = [u];
    try {
      const acc = [];
      strings(JSON.parse(u), acc, 0);
      out = acc;
    } catch {}
    return out.map((x) => path.resolve(CWD, x));
  },
  trim_quotes: (s) => [path.resolve(CWD, s.trim().replace(/^["'`]+|["'`]+$/g, ''))],
  json_then_decode: (s) => {
    try {
      const acc = [];
      strings(JSON.parse(s.trim()), acc, 0);
      return acc.map((x) => path.resolve(CWD, decodeOr(x, lossy(x))));
    } catch {
      return [];
    }
  },
};

function hits(s) {
  const found = [];
  const opened = new Map();
  for (const [name, reader] of Object.entries(READERS)) {
    let paths;
    try {
      paths = reader(s);
    } catch {
      continue;
    }
    for (const p of paths) {
      if (names(p)) {
        found.push([name, p]);
        break;
      }
      if (typeof p === 'string' && !opened.has(p)) opened.set(p, name);
    }
  }
  return [found, [...opened].map(([p, name]) => [name, p])];
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity, terminal: false });
let out = [];
rl.on('line', (line) => {
  if (line === 'null') {
    process.stdout.write(out.join(''));
    out = [];
    return;
  }
  out.push(JSON.stringify(hits(JSON.parse(line))) + '\n');
});
