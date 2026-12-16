import { readdirSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';

// Byte-preserving log secret redactor.
// Order is exact: (1) API keys, (2) emails, (3) cards.
// Keys and emails use trigger-anchored scans ('_' and '@' via indexOf, which
// is a native memchr) instead of full regex passes: the email regex tries a
// local-part match at every word character and is quadratic on long
// alphanumeric runs, while the anchored scan only touches real candidates.
// Both scans reproduce the spec regex semantics exactly (fuzz-verified
// against the three spec regexes). Cards keep the spec regex: digit runs
// are too frequent in logs for a JS loop to beat the native engine.
// Input is decoded as latin1 so every byte round-trips unchanged.

const KEY = new Uint8Array(128), LOC = new Uint8Array(128),
      DOM = new Uint8Array(128), LET = new Uint8Array(128);
for (let c = 48; c <= 57; c++) KEY[c] = LOC[c] = DOM[c] = 1;
for (let c = 65; c <= 90; c++) KEY[c] = LOC[c] = DOM[c] = LET[c] = 1;
for (let c = 97; c <= 122; c++) KEY[c] = LOC[c] = DOM[c] = LET[c] = 1;
KEY[95] = KEY[45] = 1;
LOC[46] = LOC[95] = LOC[37] = LOC[43] = LOC[45] = 1;
DOM[46] = DOM[45] = 1;

function keys(s) {
  let i = s.indexOf('_');
  if (i < 0) return s;
  let out = '', last = 0;
  const n = s.length;
  while (i >= 0) {
    let start = -1;
    if (i >= 2 && s.charCodeAt(i - 1) === 107) { // 'k'
      const a = s.charCodeAt(i - 2);
      if (a === 115 || a === 112) start = i - 2; // sk_ / pk_
      else if (a === 102 && i >= 3 && s.charCodeAt(i - 3) === 109) start = i - 3; // mfk_
    }
    if (start >= last) {
      let j = i + 1;
      while (j < n) {
        const c = s.charCodeAt(j);
        if (c < 128 && KEY[c]) j++; else break;
      }
      if (j - i >= 13) { // at least 12 body chars after '_'
        out += s.slice(last, start) + '[KEY]';
        last = j;
        i = s.indexOf('_', j);
        continue;
      }
    }
    i = s.indexOf('_', i + 1);
  }
  return last ? out + s.slice(last) : s;
}

function emails(s) {
  let at = s.indexOf('@');
  if (at < 0) return s;
  let out = '', last = 0;
  const n = s.length;
  while (at >= 0) {
    let ls = at;
    while (ls > last) {
      const c = s.charCodeAt(ls - 1);
      if (c < 128 && LOC[c]) ls--; else break;
    }
    let end = -1;
    if (ls < at) {
      let de = at + 1;
      while (de < n) {
        const c = s.charCodeAt(de);
        if (c < 128 && DOM[c]) de++; else break;
      }
      // Greedy domain backtracks to the rightmost dot that still leaves a
      // TLD of at least two letters; the TLD then takes the full letter run.
      for (let d = de - 1; d > at + 1; d--) {
        if (s.charCodeAt(d) === 46) {
          const c1 = d + 1 < n ? s.charCodeAt(d + 1) : 0;
          const c2 = d + 2 < n ? s.charCodeAt(d + 2) : 0;
          if (c1 < 128 && LET[c1] && c2 < 128 && LET[c2]) {
            let te = d + 3;
            while (te < n) {
              const c = s.charCodeAt(te);
              if (c < 128 && LET[c]) te++; else break;
            }
            end = te;
            break;
          }
        }
      }
    }
    if (end > 0) {
      out += s.slice(last, ls) + '[EMAIL]';
      last = end;
      at = s.indexOf('@', end);
    } else {
      at = s.indexOf('@', at + 1);
    }
  }
  return last ? out + s.slice(last) : s;
}

const redact = s => emails(keys(s))
  .replace(/\b(?:\d{4}[- ]?){3}\d{4}\b/g, '[CARD]');

const IN = process.env.MAKEFUN_INPUT_DIR || '/input';
const OUT = process.env.MAKEFUN_OUTPUT_DIR || '/output';
let files = null;
try { files = readdirSync(IN).filter(f => f.endsWith('.in')); } catch { files = null; }
if (files && files.length) {
  for (const f of files) {
    const out = redact(readFileSync(IN + '/' + f, 'latin1'));
    const dest = OUT + '/' + f.slice(0, -3) + '.out';
    try { writeFileSync(dest, out, 'latin1'); }
    catch { mkdirSync(OUT, { recursive: true }); writeFileSync(dest, out, 'latin1'); }
  }
} else {
  process.stdout.write(redact(readFileSync(0, 'latin1')), 'latin1');
}
