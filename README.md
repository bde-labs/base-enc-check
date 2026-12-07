# base-enc-check

Check that one base64, base64url, base32, base32hex or hex string uses the single strict RFC 4648 spelling, because lenient decoders accept many spellings of the same bytes.

[![Checks](https://github.com/bde-labs/base-enc-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/base-enc-check/actions/workflows/checks.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

For example, Python 3.9 to 3.13 decode both `Zg==` and `Zh==` to the byte `f`, even with `validate=True`.
Only `Zg==` is canonical: RFC 4648 Section 3.5 says the unused pad bits must be zero.

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/base-enc-check base-enc-check check --variant b64 Zh==
pipx install git+https://github.com/bde-labs/base-enc-check
python3 -B -m base_enc_check check --variant b64 --file samples/pad-bits-b64.txt
```

```text
$ python3 -B -m base_enc_check check --variant b64 --file samples/pad-bits-b64.txt
error: nonzero-pad-bits: offset 2: the last data character has 2 unused low bits that are not all zero, so this is not the canonical encoding (RFC 4648 Section 3.5)
summary: variant=b64 characters=4 data=3 padding=1 bytes=2
canonical: Zm8=
check: FAIL (1 errors, 0 info)
$ python3 -B -m base_enc_check canon --variant b64 Zm9=
Zm8=
$ python3 -B -m base_enc_check decode --variant b64 --file samples/foobar-b64.txt
666f6f626172
$ python3 -B -m base_enc_check check --auto ZmZm
valid: b64 b64url
check: PASS (2 of 5 variants have no errors)
```

A wrapped, lowercase base32 string fails until you allow line breaks; then the tool prints the canonical form:

```text
$ python3 -B -m base_enc_check check --variant b32 --allow-line-breaks --file samples/wrapped-b32.txt
info: line-break: input: skipped 1 CR or LF characters because of --allow-line-breaks (RFC 4648 Sections 3.1, 3.3)
info: lowercase: offset 0: 9 lowercase letters; b32 is case-insensitive and its canonical form is uppercase (RFC 4648 Section 6)
summary: variant=b32 characters=17 data=10 padding=6 bytes=6
canonical: MZXW6YTBOI======
check: PASS (0 errors, 2 info)
```

## Usage

```text
base-enc-check check  (--variant V | --auto) [STRING | --file FILE] [options] [--json]
base-enc-check canon  --variant V [STRING | --file FILE] [options]
base-enc-check decode --variant V [STRING | --file FILE] [options]
```

- `V` is one of `b16` (hex), `b32`, `b32hex`, `b64` or `b64url`.
- Give exactly one of `STRING` or `--file FILE`. Put `--` before a string that starts with `-`, for example `check --variant b64url --no-pad -- -_8`.
- `--file` drops one final LF or CRLF and then allows at most 1,048,576 bytes. Offsets count characters of `STRING` or bytes of the file.
- `--allow-line-breaks` skips CR and LF (reported as info). `--strict-case` makes lowercase in `b16`, `b32` and `b32hex` an error. `--no-pad` means padding must be absent, as in JWS-style base64url.
- `check` reports every problem and prints `canonical: ...` when the strict spelling differs from the input. `--auto` lists every variant in which the string has no errors.
- `canon` prints the canonical spelling. It refuses input with characters outside the alphabet, misplaced `=`, or an impossible length.
- `decode` prints the bytes as lowercase hex. It refuses any input that has an error.
- Exit codes: `0` no errors, `1` at least one error (or a refusal), `2` usage or input error. `canon` exits `0` whenever it prints a spelling, even when it repaired errors such as non-zero pad bits; it exits `1` only when it refuses.

## What it checks

- **Alphabet (RFC 4648 Sections 3.3, 4 to 8):** every character outside the variant's alphabet, with its offset and code point. Spaces, tabs, `-` or `_` in `b64`, `+` or `/` in `b64url`, and `=` in `b16` are errors. Only ASCII `a` to `z` count as lowercase.
- **Padding (Sections 3.2, 4, 6):** `=` before the end of the data, missing, short or excess padding, and padding under `--no-pad`.
- **Length:** data lengths that no encoding produces, such as 1 modulo 4 in base64 or 1, 3 or 6 modulo 8 in base32.
- **Pad bits (Section 3.5):** unused low bits of the last data character that are not zero.
- **RFC test vectors (Section 10):** all 28 rows are in the test suite and pass with no findings. The Section 10 inputs are ASCII text written as octets (Verified erratum 5855). The Reported errata 4889 and 8669 are not applied.

The decoder is written by hand. It never calls a library decoder, so its verdicts do not depend on lenient library behavior.

## Scope and non-goals

- No base58, base45, Bech32, z-base-32, Crockford base32, IMAP modified base64, or percent-encoding.
- No MIME (RFC 2045) or JWS (RFC 7515) profiles beyond the two tool options named after them.
- No streaming input, no network access, and no judgment of whether the decoded bytes are a valid token or key.
- Do not paste a real secret into any tool you do not control. This tool runs locally, but `decode` prints the bytes as hex, so keep it off real secrets anyway.

## Contributing

Issues, new fixtures and pull requests are welcome, especially reports of how other decoders treat non-zero pad bits. Please keep fixtures to the RFC 4648 test vectors or made-up strings, never a real token, key or secret. Run `bash check` before you open a pull request. It needs only Python 3.9 or newer.

Report bugs or request checks at https://github.com/bde-labs/base-enc-check/issues. Ask questions and share fixtures at https://github.com/bde-labs/base-enc-check/discussions.
