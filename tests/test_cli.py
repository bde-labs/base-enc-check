import io
import json
import os
import shlex
import subprocess
import sys
import unittest

from base_enc_check import cli
from tests.helpers import ROOT, SAMPLES

PAD_BITS = ("error: nonzero-pad-bits: offset 2: the last data character has 2 unused low bits that are not all "
            "zero, so this is not the canonical encoding (RFC 4648 Section 3.5)")
LOWER = ("info: lowercase: offset 0: 9 lowercase letters; b32 is case-insensitive and its canonical form is "
         "uppercase (RFC 4648 Section 6)")
OUTPUTS = [
    ("foobar-b64.txt", ["--variant", "b64"], 0, [
        "summary: variant=b64 characters=8 data=8 padding=0 bytes=6",
        "check: PASS (0 errors, 0 info)",
    ]),
    ("pad-bits-b64.txt", ["--variant", "b64"], 1, [
        PAD_BITS,
        "summary: variant=b64 characters=4 data=3 padding=1 bytes=2",
        "canonical: Zm8=",
        "check: FAIL (1 errors, 0 info)",
    ]),
    ("wrapped-b32.txt", ["--variant", "b32"], 1, [
        "error: non-alphabet: offset 8: character U+000A is not in the b32 alphabet (RFC 4648 Sections 3.3, 6); "
        "--allow-line-breaks skips CR and LF",
        LOWER,
        "summary: variant=b32 characters=17 data=10 padding=6 bytes=-",
        "check: FAIL (1 errors, 1 info)",
    ]),
    ("wrapped-b32.txt", ["--variant", "b32", "--allow-line-breaks"], 0, [
        "info: line-break: input: skipped 1 CR or LF characters because of --allow-line-breaks "
        "(RFC 4648 Sections 3.1, 3.3)",
        LOWER,
        "summary: variant=b32 characters=17 data=10 padding=6 bytes=6",
        "canonical: MZXW6YTBOI======",
        "check: PASS (0 errors, 2 info)",
    ]),
    ("wrapped-b32.txt", ["--variant", "b32", "--allow-line-breaks", "--strict-case"], 1, [
        "error: lowercase: offset 0: 9 lowercase letters; b32 is case-insensitive and its canonical form is "
        "uppercase (RFC 4648 Section 6); --strict-case rejects them (RFC 4648 Section 12)",
        "info: line-break: input: skipped 1 CR or LF characters because of --allow-line-breaks "
        "(RFC 4648 Sections 3.1, 3.3)",
        "summary: variant=b32 characters=17 data=10 padding=6 bytes=6",
        "canonical: MZXW6YTBOI======",
        "check: FAIL (1 errors, 1 info)",
    ]),
]
SAMPLE_BYTES = {
    "foobar-b64.txt": b"Zm9vYmFy\n",
    "pad-bits-b64.txt": b"Zm9=\n",
    "wrapped-b32.txt": b"mzxw6ytb\noi======\n",
}


class MemoryOpener:
    def __init__(self, files):
        self.files = files

    def __call__(self, path, mode="r"):
        if path not in self.files:
            raise OSError("no such file")
        data = self.files[path]
        if isinstance(data, Exception):
            raise data
        return io.BytesIO(data)


def call(argv, files=None):
    out = io.StringIO()
    err = io.StringIO()
    opener = MemoryOpener(files) if files is not None else open
    code = cli.main(argv, stdout=out, stderr=err, opener=opener)
    return code, out.getvalue(), err.getvalue()


def lines(*items):
    return "\n".join(items) + "\n"


class CliTests(unittest.TestCase):
    def test_sample_outputs(self):
        self.assertEqual(sorted(os.listdir(SAMPLES)), sorted(SAMPLE_BYTES))
        for name, data in SAMPLE_BYTES.items():
            with open(os.path.join(SAMPLES, name), "rb") as handle:
                self.assertEqual(handle.read(), data)
        for name, options, code, expected in OUTPUTS:
            with self.subTest(sample=name, options=options):
                got = call(["check"] + options + ["--file", os.path.join(SAMPLES, name)])
                self.assertEqual(got, (code, lines(*expected), ""))

    def test_check_strings(self):
        self.assertEqual(call(["check", "--variant", "b64", "Zg=="]), (0, lines(
            "summary: variant=b64 characters=4 data=2 padding=2 bytes=1",
            "check: PASS (0 errors, 0 info)"), ""))
        self.assertEqual(call(["check", "--variant", "b64url", "--no-pad", "--", "-_8"]), (0, lines(
            "summary: variant=b64url characters=3 data=3 padding=0 bytes=2",
            "check: PASS (0 errors, 0 info)"), ""))
        self.assertEqual(call(["check", "--variant", "b64", "Z"]), (1, lines(
            "error: impossible-length: input: 1 data characters is 1 modulo 4, which no b64 encoding has "
            "(RFC 4648 Section 4)",
            "summary: variant=b64 characters=1 data=1 padding=0 bytes=-",
            "check: FAIL (1 errors, 0 info)"), ""))
        self.assertEqual(call(["check", "--variant", "b16", ""]), (0, lines(
            "summary: variant=b16 characters=0 data=0 padding=0 bytes=0",
            "check: PASS (0 errors, 0 info)"), ""))
        code, out, err = call(["check", "--variant", "b64", "Zm9v\udcff"])
        self.assertEqual((code, err), (1, ""))
        self.assertIn("character U+DCFF is not in the b64 alphabet", out)
        self.assertTrue(out.isascii())
        self.assertEqual(call(["check", "--variant", "b64", "=="]), (1, lines(
            'error: excess-padding: input: 2 "=" pad characters, but 0 data characters need 0 '
            "(RFC 4648 Sections 3.2, 4)",
            "summary: variant=b64 characters=2 data=0 padding=2 bytes=0",
            "canonical: (empty)",
            "check: FAIL (1 errors, 0 info)"), ""))

    def test_file_reading(self):
        files = {"crlf": b"Zg==\r\n", "two": b"Zg==\n\n", "latin": b"Z\xe9==\n", "empty": b""}
        self.assertEqual(call(["check", "--variant", "b64", "--file", "crlf"], files)[0], 0)
        code, out, err = call(["check", "--variant", "b64", "--file", "two"], files)
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("error: non-alphabet: offset 4: character U+000A "))
        code, out, err = call(["check", "--variant", "b64", "--file", "latin"], files)
        self.assertTrue(out.startswith("error: non-alphabet: offset 1: character U+00E9 "))
        self.assertEqual(call(["decode", "--variant", "b32", "--file", "empty"], files), (0, "\n", ""))

    def test_canon_and_decode(self):
        cases = [
            (["canon", "--variant", "b64", "Zm9="], 0, "Zm8=\n"),
            (["canon", "--variant", "b64", "Zh"], 0, "Zg==\n"),
            (["canon", "--variant", "b16", "--strict-case", "666f"], 0, "666F\n"),
            (["canon", "--variant", "b64", "=="], 0, "\n"),
            (["canon", "--variant", "b64url", "--no-pad", "Zh=="], 0, "Zg\n"),
            (["canon", "--variant", "b32", "mz======"], 0, "MY======\n"),
            (["canon", "--variant", "b16", "666f"], 0, "666F\n"),
            (["canon", "--variant", "b32hex", "--allow-line-breaks", "CPNMU\nOJ1E8======"], 0,
             "CPNMUOJ1E8======\n"),
            (["decode", "--variant", "b64", "Zm9vYmFy"], 0, "666f6f626172\n"),
            (["decode", "--variant", "b16", "666f"], 0, "666f\n"),
            (["decode", "--variant", "b64url", "--no-pad", "--", "-_8"], 0, "fbff\n"),
            (["decode", "--variant", "b32hex", "CPNMUOJ1E8======"], 0, "666f6f626172\n"),
        ]
        for argv, code, out in cases:
            with self.subTest(argv=argv):
                self.assertEqual(call(argv), (code, out, ""))
        refusals = [
            (["canon", "--variant", "b64", "Zm!9"], [
                "error: non-alphabet: offset 2: character U+0021 is not in the b64 alphabet "
                "(RFC 4648 Sections 3.3, 4)",
                "canon: REFUSED (1 errors, 0 info)"]),
            (["canon", "--variant", "b64", "Zm9vY"], [
                "error: impossible-length: input: 5 data characters is 1 modulo 4, which no b64 encoding has "
                "(RFC 4648 Section 4)",
                "canon: REFUSED (1 errors, 0 info)"]),
            (["canon", "--variant", "b64", "Zm=9"], [
                'error: misplaced-padding: offset 2: "=" comes before the end of the data; padding goes only at '
                "the end (RFC 4648 Sections 3.2, 4)",
                "canon: REFUSED (1 errors, 0 info)"]),
            (["decode", "--variant", "b64", "Zm9="], [PAD_BITS, "decode: REFUSED (1 errors, 0 info)"]),
            (["decode", "--variant", "b16", "--strict-case", "666f"], [
                "error: lowercase: offset 3: 1 lowercase letters; b16 is case-insensitive and its canonical "
                "form is uppercase (RFC 4648 Section 8); --strict-case rejects them (RFC 4648 Section 12)",
                "decode: REFUSED (1 errors, 0 info)"]),
            (["decode", "--variant", "b64", "Zg"], [
                'error: missing-padding: input: 2 data characters need 2 "=" pad characters; use --no-pad only '
                "when the referring specification drops padding (RFC 4648 Section 3.2)",
                "decode: REFUSED (1 errors, 0 info)"]),
        ]
        for argv, expected in refusals:
            with self.subTest(argv=argv):
                self.assertEqual(call(argv), (1, lines(*expected), ""))

    def test_auto(self):
        self.assertEqual(call(["check", "--auto", "ZmZm"]), (0, lines(
            "valid: b64 b64url", "check: PASS (2 of 5 variants have no errors)"), ""))
        self.assertEqual(call(["check", "--auto", "Zh=="]), (1, lines(
            "valid: none", "check: FAIL (0 of 5 variants have no errors)"), ""))
        self.assertEqual(call(["check", "--auto", "--no-pad", "MA"]), (0, lines(
            "valid: b32 b64 b64url", "check: PASS (3 of 5 variants have no errors)"), ""))

    def test_json_report(self):
        code, out, err = call(["check", "--variant", "b64", "--json", "--file", "x"], {"x": b"Zh==\n"})
        self.assertEqual((code, err), (1, ""))
        self.assertTrue(out.endswith("}\n"))
        self.assertEqual(json.loads(out), {
            "bytes": 1,
            "canonical": "Zg==",
            "characters": 4,
            "command": "check",
            "data": 2,
            "errors": 1,
            "file": "x",
            "findings": [{
                "code": "nonzero-pad-bits",
                "message": "the last data character has 4 unused low bits that are not all zero, so this is "
                           "not the canonical encoding (RFC 4648 Section 3.5)",
                "severity": "error",
                "where": "offset 1",
            }],
            "infos": 0,
            "padding": 2,
            "result": "FAIL",
            "variant": "b64",
        })
        self.assertEqual(out, json.dumps(json.loads(out), sort_keys=True, ensure_ascii=True, indent=2) + "\n")
        code, out, err = call(["check", "--variant", "b64", "--json", "Z!"])
        report = json.loads(out)
        self.assertEqual((code, report["bytes"], report["canonical"], report["file"], report["result"]),
                         (1, None, None, None, "FAIL"))
        code, out, err = call(["check", "--auto", "--json", "ZmZm"])
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(out), {"command": "check", "file": None, "result": "PASS",
                                           "valid": ["b64", "b64url"], "variant": "auto"})
        code, out, err = call(["check", "--auto", "--json", "--file", "x"], {"x": b"Zh==\n"})
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(json.loads(out), {"command": "check", "file": "x", "result": "FAIL", "valid": [],
                                           "variant": "auto"})

    def test_usage_errors(self):
        usage = [
            [],
            ["check"],
            ["check", "Zg=="],
            ["check", "--variant", "b64", "--auto", "Zg=="],
            ["check", "--variant", "b58", "Zg=="],
            ["check", "--var", "b64", "Zg=="],
            ["canon", "Zg=="],
            ["canon", "--variant", "b64", "--json", "Zg=="],
            ["decode", "--auto", "Zg=="],
            ["check", "--variant", "b64", "-_8"],
            ["check", "--variant", "b64", "Zg==", "Zg=="],
            ["verify", "--variant", "b64", "Zg=="],
        ]
        for argv in usage:
            with self.subTest(argv=argv):
                code, out, err = call(argv)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("usage: base-enc-check", err)
        code, out, err = call(["--help"])
        self.assertEqual((code, err), (0, ""))
        self.assertIn(cli.DESCRIPTION, " ".join(out.split()))
        for command in ("check", "canon", "decode"):
            code, out, err = call([command, "--help"])
            self.assertEqual((code, err), (0, ""))
            self.assertIn("--allow-line-breaks", out)

    def test_input_errors(self):
        big = b"A" * 1048577
        cases = [
            (["check", "--variant", "b64"], {}, "give exactly one of STRING or --file"),
            (["check", "--variant", "b64", "--file", "a", "Zg=="], {"a": b""}, "give exactly one of STRING or --file"),
            (["check", "--variant", "b64", "--file", "missing"], {}, 'cannot read the file "missing"'),
            (["canon", "--variant", "b64", "--file", "bad"], {"bad": ValueError("x")}, 'cannot read the file "bad"'),
            (["decode", "--variant", "b64", "--file", "big"], {"big": big},
             'the file "big" has more than 1048576 bytes before its final line break'),
            (["check", "--variant", "b64", "--json", "--file", "missing"], {}, 'cannot read the file "missing"'),
            (["check", "--variant", "b64", "A" * 1048577], None, "the string is longer than 1048576 characters"),
        ]
        for argv, files, reason in cases:
            with self.subTest(reason=reason, argv=argv[:4]):
                self.assertEqual(call(argv, files), (2, "", "base-enc-check: error: %s\n" % reason))

    def test_readme_examples(self):
        with open(os.path.join(ROOT, "README.md"), encoding="ascii") as handle:
            readme = handle.read()
        blocks = [b.split("```", 1)[0] for b in readme.split("```text\n")[1:]]
        prefix = "$ python3 -B -m base_enc_check "
        runs = 0
        for block in blocks:
            chunks = [c for c in ("\n" + block).split("\n" + prefix) if c.strip()]
            if not block.startswith(prefix):
                continue
            for chunk in chunks:
                command, _, expected = chunk.partition("\n")
                expected = expected.rstrip("\n") + "\n"
                argv = [os.path.join(ROOT, a) if a.startswith("samples/") else a for a in shlex.split(command)]
                code, out, err = call(argv)
                with self.subTest(command=command):
                    self.assertEqual((out, err), (expected, ""))
                    self.assertIn(code, (0, 1))
                runs += 1
        self.assertEqual(runs, 5)
        self.assertIn("uvx --from git+https://github.com/bde-labs/base-enc-check base-enc-check ", readme)
        self.assertIn("pipx install git+https://github.com/bde-labs/base-enc-check\n", readme)

    def test_subprocess_module_entry(self):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        for module in ("base_enc_check", "base_enc_check.cli"):
            with self.subTest(module=module):
                result = subprocess.run(
                    [sys.executable, "-B", "-m", module, "canon", "--variant", "b64url", "--no-pad", "--", "-_9"],
                    cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"-_8\n", b""))


if __name__ == "__main__":
    unittest.main()
