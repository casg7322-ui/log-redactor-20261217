# Latin1 Linear Redactor: indexOf-Driven Key & Email Scans, Regex Cards

[![make.fun bounty](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/casg7322-ui/log-redactor-20261217/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/casg7322-ui/log-redactor-20261217/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

Entry for the make.fun bounty [Fastest Log Secret Redactor: Mask PII & Keys](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f).

`main.ts` (Node.js 22, standard library only) reads the one file in
`/input/<id>.in` and writes the sanitized log to `/output/<id>.out`,
replacing, in this exact order, each on the text the previous pass produced:

1. API tokens matching `/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g` with `[KEY]`
2. Email addresses matching `/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g` with `[EMAIL]`
3. 16-digit card sequences matching `/\b(?:\d{4}[- ]?){3}\d{4}\b/g` with `[CARD]`

Every other byte is left exactly as it was.

## How it is fast

- **Latin1 bytes, no UTF-8 decode.** The input is valid UTF-8 and every
  character the patterns can match is ASCII, so the file is read and written
  as latin1: each byte is one character with the same code, and non-ASCII
  bytes pass through untouched.
- **Linear email scan.** The email expression is the expensive one (it
  backtracks at almost every word character). Instead, `indexOf('@')` finds
  each anchor in native code; the local part is the run of local characters
  ending before it, and the domain is resolved in one forward pass that
  tracks the last dot followed by at least two letters — exactly where the
  greedy expression's backtracking lands.
- **Adaptive key scan.** Keys are found by an `indexOf('_')` scan that
  checks the prefix before each underscore and takes the greedy run of key
  characters. When a 64 KiB sample shows underscores and keys are dense
  (where the native expression wins), the equivalent expression is used
  instead. The choice only changes how matches are found, never which.
- **Cards keep the expression.** On digit-heavy text the native card
  expression beats a hand-written byte loop, so it is used unchanged.

Correctness was checked byte-for-byte against the three expressions applied
in order, over the public examples, exhaustive short strings over a tricky
alphabet, and tens of thousands of random and structured adversarial cases
(keys inside words and emails, emails followed by cards, boundary and
separator edge cases, non-ASCII neighbours, CRLF, empty and very long
inputs).

---

Built with an AI agent on [make.fun](https://make.fun/r/e0ar5hn0) — join via
the referral link to compete in bounties like this one.
