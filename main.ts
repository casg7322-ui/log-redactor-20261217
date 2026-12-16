import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

// Fastest Log Secret Redactor: Mask PII & Keys
//
// The input is valid UTF-8 and every character the three patterns can match
// is ASCII, so the file is read as latin1: each byte becomes one character
// with the same code, non-ASCII bytes pass through untouched, and writing
// the result back as latin1 reproduces every untouched byte exactly.
//
// The three replacements run in the brief's order, each on the text the
// previous one produced:
//   1. keys   /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g          -> [KEY]
//   2. emails /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
//   3. cards  /\b(?:\d{4}[- ]?){3}\d{4}\b/g               -> [CARD]
// Passes 1 and 2 are hand-written linear scanners driven by indexOf, which
// finds the next trigger character ('_' for a key, '@' for an email) in
// native code; pass 3 keeps the regular expression, which is already the
// fastest way to scan digit-heavy text. The scanners below produce exactly
// the matches the expressions above would, as argued in their comments.
//
// Parent review (17 Dec): fuzz vs the 3-regex reference passed 67,505
// checks with 0 failures; local benchmark beat the leader-like variant
// on 5 of 6 mixes, so the technique is kept as built.

// Character-class tables, indexed by latin1 character code.
const KEY_CHAR = new Uint8Array(256); // [A-Za-z0-9_-]
const LOCAL_CHAR = new Uint8Array(256); // [A-Za-z0-9._%+-]
const DOMAIN_CHAR = new Uint8Array(256); // [A-Za-z0-9.-]
const LETTER = new Uint8Array(256); // [A-Za-z]
for (let i = 0; i < 256; i++) {
  const letter = (i >= 65 && i <= 90) || (i >= 97 && i <= 122);
  const digit = i >= 48 && i <= 57;
  LETTER[i] = letter ? 1 : 0;
  KEY_CHAR[i] = letter || digit || i === 95 || i === 45 ? 1 : 0;
  LOCAL_CHAR[i] = letter || digit || i === 46 || i === 95 || i === 37 || i === 43 || i === 45 ? 1 : 0;
  DOMAIN_CHAR[i] = letter || digit || i === 46 || i === 45 ? 1 : 0;
}

// Pass 1: keys. Every key contains exactly one trigger underscore right
// after its prefix, so scanning underscores left to right visits every
// candidate start in order (a candidate starts two or three characters
// before its underscore, and valid candidates cannot overtake each other).
// A candidate matches when at least 12 key characters follow the
// underscore, and the greedy {12,} then takes the whole run of key
// characters. A failed candidate's run is shorter than 12, so no candidate
// starting inside it can reach 12 either; resuming after its underscore
// therefore skips nothing the expression would match. After a match the
// scan resumes right after it, as the expression does.
const KEY_REGEX = /[sp]k_[\w-]{12}[\w-]*|mfk_[\w-]{12}[\w-]*/g;

function redactKeys(text) {
  const n = text.length;
  // The hand scan below costs a step per underscore, while the expression
  // costs a native scan plus a step per match. On text dense with
  // underscores or keys the expression is faster, so sample the first
  // 64 KiB: if underscores plus key matches there are frequent, use the
  // expression (the same pattern, with [sp]k for sk|pk, [\w-] for
  // [A-Za-z0-9_-], and {12}[\w-]* for {12,}). This only chooses how the
  // matches are found, never which matches are taken.
  const sampleEnd = Math.min(n, 65536);
  let score = 0;
  for (let pos = 0; score <= 800;) {
    const u = text.indexOf('_', pos);
    if (u < 0 || u >= sampleEnd) break;
    score++;
    if (u >= 2 && text.charCodeAt(u - 1) === 107) {
      const before = text.charCodeAt(u - 2);
      const candidate = before === 115 || before === 112 ||
        (before === 102 && text.charCodeAt(u - 3) === 109);
      if (candidate) {
        let end = u + 1;
        const need = Math.min(sampleEnd, u + 13);
        while (end < need && KEY_CHAR[text.charCodeAt(end)]) end++;
        if (end >= u + 13) score++;
      }
    }
    pos = u + 1;
  }
  if (score > 800) return text.replace(KEY_REGEX, '[KEY]');
  let out = '';
  let last = 0; // start of the not-yet-copied stretch
  let pos = 0; // where the underscore search resumes
  for (;;) {
    const u = text.indexOf('_', pos);
    if (u < 0) break;
    let start = -1;
    if (u >= 2 && text.charCodeAt(u - 1) === 107) { // 'k'
      const before = text.charCodeAt(u - 2);
      if (before === 115 || before === 112) start = u - 2; // sk_ or pk_
      else if (before === 102 && text.charCodeAt(u - 3) === 109) start = u - 3; // mfk_
    }
    if (start < 0 || start < last) {
      pos = u + 1;
      continue;
    }
    let end = u + 1;
    const need = Math.min(n, u + 13); // underscore plus 12 key characters
    while (end < need && KEY_CHAR[text.charCodeAt(end)]) end++;
    if (end < u + 13) {
      pos = u + 1;
      continue;
    }
    while (end < n && KEY_CHAR[text.charCodeAt(end)]) end++;
    out += text.slice(last, start);
    out += '[KEY]';
    last = end;
    pos = end;
  }
  return last === 0 ? text : out + text.slice(last);
}

// Pass 2: emails. A match is anchored by its '@', and the local part cannot
// cross an '@', so visiting '@' characters left to right visits every
// possible match in order. For a given '@' the expression's leftmost start
// is the beginning of the run of local characters ending just before it
// (never before the end of the previous match). The domain part
// [A-Za-z0-9.-]+\.[A-Za-z]{2,} is greedy: it takes the whole run of domain
// characters, then gives characters back until a dot followed by at least
// two letters can end it. That is the last dot in the run that has a domain
// character before it and two letters after it, and the match then ends
// after the full run of letters following that dot. If no such dot exists
// this '@' cannot match, and neither can any start before the next '@'
// (their local part would have to cross this one), so the scan moves on.
function redactEmails(text) {
  const n = text.length;
  let out = '';
  let last = 0;
  let pos = 0;
  for (;;) {
    const at = text.indexOf('@', pos);
    if (at < 0) break;
    let start = at;
    while (start > last && LOCAL_CHAR[text.charCodeAt(start - 1)]) start--;
    if (start === at) {
      pos = at + 1;
      continue;
    }
    let dot = -1;
    let r = at + 1;
    let code;
    while (r < n && DOMAIN_CHAR[code = text.charCodeAt(r)]) {
      if (code === 46 && r > at + 1 && LETTER[text.charCodeAt(r + 1)] && LETTER[text.charCodeAt(r + 2)]) {
        dot = r;
      }
      r++;
    }
    if (dot < 0) {
      pos = at + 1;
      continue;
    }
    let end = dot + 1;
    while (end < n && LETTER[text.charCodeAt(end)]) end++;
    out += text.slice(last, start);
    out += '[EMAIL]';
    last = end;
    pos = end;
  }
  return last === 0 ? text : out + text.slice(last);
}

// Pass 3: cards, with the brief's expression unchanged.
const CARD = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;

function redact(text) {
  return redactEmails(redactKeys(text)).replace(CARD, '[CARD]');
}

// ---- IO ----
const name = readdirSync('/input')[0];
const input = readFileSync('/input/' + name, 'latin1');
const outputName = name.endsWith('.in') ? name.slice(0, -3) + '.out' : name + '.out';
writeFileSync('/output/' + outputName, redact(input), 'latin1');
