# Fastest Log Secret Redactor: Mask PII & Keys

[![make.fun](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/emasinves0-commits/log-secret-redactor/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/emasinves0-commits/log-secret-redactor/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

`main.mjs` reads raw log text from `/input/<id>.in`, writes the sanitized
text to `/output/<id>.out`, and replaces, in exact order:

1. API tokens `(sk|pk|mfk)_[A-Za-z0-9_-]{12,}` with `[KEY]`
2. Email addresses with `[EMAIL]`
3. 16-digit card sequences with `[CARD]`

With no `/input` files it reads stdin and writes stdout (the public sample
path). Input is decoded as latin1, so every non-sensitive byte round-trips
unchanged.

## Why it is fast

The obvious implementation is three regex passes. That is slow where it
hurts: the email regex attempts a local-part match at every word character,
which is quadratic on long alphanumeric runs (measured ~4.1 s on an 8 MB
long-run corpus, vs ~20 ms here). Instead:

- **Keys** are found by hopping between `_` characters with `indexOf`
  (native memchr), checking the `sk`/`pk`/`mfk` prefix backwards and
  scanning the token body forwards.
- **Emails** are found by hopping between `@` characters, expanding the
  local part left and the domain right, then taking the rightmost dot that
  still leaves a two-letter TLD — exactly the greedy-regex backtracking
  result.
- **Cards** keep the spec regex: digit runs are so frequent in logs that a
  hand-written JS loop loses to the native regex engine (measured).

Both hand-written scans were fuzz-verified against the three spec regexes
on 30,000 random adversarial inputs (overlapping keys inside emails, cards
with mixed separators, boundary digits, invalid TLDs, binary bytes) with
zero mismatches, and benchmarked one-shot (process CPU, the scored metric)
against the triple-regex version on a 14.5 MB dense log: ~0.32 s vs
~0.47 s total CPU.

Run: `node main.mjs` (also runs under Bun).
