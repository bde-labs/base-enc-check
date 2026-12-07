import random
import unittest

from base_enc_check import codec, rules
from tests.helpers import VECTORS, codes, run

# (text, variant, options, [(severity, code, where)], (data, padding, octets, canonical))
CASES = [
    ('', 'b64', {}, [], (0, 0, b'', '')),
    ('Zg==', 'b64', {}, [], (2, 2, b'f', 'Zg==')),
    ('Zh==', 'b64', {}, [('error', 'nonzero-pad-bits', 'offset 1')], (2, 2, b'f', 'Zg==')),
    ('Zm9=', 'b64', {}, [('error', 'nonzero-pad-bits', 'offset 2')], (3, 1, b'fo', 'Zm8=')),
    ('MZ======', 'b32', {}, [('error', 'nonzero-pad-bits', 'offset 1')], (2, 6, b'f', 'MY======')),
    ('CP======', 'b32hex', {}, [('error', 'nonzero-pad-bits', 'offset 1')], (2, 6, b'f', 'CO======')),
    ('Zg', 'b64', {}, [('error', 'missing-padding', 'input')], (2, 0, b'f', 'Zg==')),
    ('Zg', 'b64', {'no_pad': True}, [], (2, 0, b'f', 'Zg')),
    ('Zg==', 'b64', {'no_pad': True}, [('error', 'unexpected-padding', 'input')], (2, 2, b'f', 'Zg')),
    ('Zg=', 'b64', {}, [('error', 'short-padding', 'input')], (2, 1, b'f', 'Zg==')),
    ('Zg===', 'b64', {}, [('error', 'excess-padding', 'input')], (2, 3, b'f', 'Zg==')),
    ('Zm9v=', 'b64', {}, [('error', 'excess-padding', 'input')], (4, 1, b'foo', 'Zm9v')),
    ('==', 'b64', {}, [('error', 'excess-padding', 'input')], (0, 2, b'', '')),
    ('Z', 'b64', {}, [('error', 'impossible-length', 'input')], (1, 0, None, None)),
    ('Z===', 'b64', {}, [('error', 'impossible-length', 'input')], (1, 3, None, None)),
    ('MZXW6Y==', 'b32', {}, [('error', 'impossible-length', 'input')], (6, 2, None, None)),
    ('666', 'b16', {}, [('error', 'impossible-length', 'input')], (3, 0, None, None)),
    ('Zm 9v', 'b64', {}, [('error', 'non-alphabet', 'offset 2')], (4, 0, None, None)),
    ('Zm\t9v', 'b64', {}, [('error', 'non-alphabet', 'offset 2')], (4, 0, None, None)),
    ('Zm_9', 'b64', {}, [('error', 'non-alphabet', 'offset 2')], (3, 0, None, None)),
    ('Zm/9', 'b64url', {}, [('error', 'non-alphabet', 'offset 2')], (3, 0, None, None)),
    ('Zm9v\n', 'b64', {}, [('error', 'non-alphabet', 'offset 4')], (4, 0, None, None)),
    ('Zm9v\r\nYmFy', 'b64', {'allow_line_breaks': True}, [('info', 'line-break', 'input')], (8, 0, b'foobar', 'Zm9vYmFy')),
    ('Zm-9', 'b64', {}, [('error', 'non-alphabet', 'offset 2')], (3, 0, None, None)),
    ('Zm+9', 'b64url', {}, [('error', 'non-alphabet', 'offset 2')], (3, 0, None, None)),
    ('Zm=9', 'b64', {}, [('error', 'misplaced-padding', 'offset 2')], (3, 0, None, None)),
    ('Zg=\n=', 'b64', {}, [('error', 'non-alphabet', 'offset 3')], (2, 2, None, None)),
    ('Zg=\n=', 'b64', {'allow_line_breaks': True}, [('info', 'line-break', 'input')], (2, 2, b'f', 'Zg==')),
    ('666f', 'b16', {}, [('info', 'lowercase', 'offset 3')], (4, 0, b'fo', '666F')),
    ('666f', 'b16', {'strict_case': True}, [('error', 'lowercase', 'offset 3')], (4, 0, b'fo', '666F')),
    ('mzxw6===', 'b32', {}, [('info', 'lowercase', 'offset 0')], (5, 3, b'foo', 'MZXW6===')),
    ('cpnmu===', 'b32hex', {}, [('info', 'lowercase', 'offset 0')], (5, 3, b'foo', 'CPNMU===')),
    ('M\u0131======', 'b32', {}, [('error', 'non-alphabet', 'offset 1')], (1, 6, None, None)),
    ('\u017fY======', 'b32', {}, [('error', 'non-alphabet', 'offset 0')], (1, 6, None, None)),
    ('6\u212a', 'b16', {}, [('error', 'non-alphabet', 'offset 1')], (1, 0, None, None)),
    ('6=', 'b16', {}, [('error', 'non-alphabet', 'offset 1')], (1, 0, None, None)),
    ('-_8=', 'b64url', {}, [], (3, 1, b'\xfb\xff', '-_8=')),
    ('Zh', 'b64', {}, [('error', 'missing-padding', 'input'), ('error', 'nonzero-pad-bits', 'offset 1')], (2, 0, b'f', 'Zg==')),
    (' Zg==', 'b64', {}, [('error', 'non-alphabet', 'offset 0')], (2, 2, None, None)),
    ('Zg==\r', 'b64', {}, [('error', 'non-alphabet', 'offset 4')], (2, 2, None, None)),
    ('MZXW6YQ=', 'b32', {}, [], (7, 1, b'foob', 'MZXW6YQ=')),
    ('Zh', 'b64url', {'no_pad': True}, [('error', 'nonzero-pad-bits', 'offset 1')], (2, 0, b'f', 'Zg')),
    ('zg==', 'b16', {}, [('error', 'non-alphabet', 'offset 0'), ('error', 'non-alphabet', 'offset 1'), ('error', 'non-alphabet', 'offset 2'), ('error', 'non-alphabet', 'offset 3')], (0, 0, None, None)),
    ('66\r\n6F', 'b16', {'allow_line_breaks': True}, [('info', 'line-break', 'input')], (4, 0, b'fo', '666F')),
    ('ZG9n', 'b32', {'no_pad': True}, [('error', 'non-alphabet', 'offset 2'), ('info', 'lowercase', 'offset 3')], (3, 0, None, None)),
    ('Zm9v\udcff', 'b64', {}, [('error', 'non-alphabet', 'offset 4')], (4, 0, None, None)),
    ('MY', 'b32', {'no_pad': True}, [], (2, 0, b'f', 'MY')),
    ('Zm9v', 'b64', {'strict_case': True}, [], (4, 0, b'foo', 'Zm9v')),
    ('MZXW6===', 'b32hex', {}, [('error', 'non-alphabet', 'offset 1'), ('error', 'non-alphabet', 'offset 2'), ('error', 'non-alphabet', 'offset 3')], (2, 3, None, None)),
    ('Zg==', 'b64url', {}, [], (2, 2, b'f', 'Zg==')),
    ('Z=g=', 'b64', {}, [('error', 'misplaced-padding', 'offset 1')], (2, 1, None, None)),
]

MESSAGES = [
    ("Zm 9v", "b64", {}, "error", "non-alphabet", "offset 2",
     "character U+0020 is not in the b64 alphabet (RFC 4648 Sections 3.3, 4)"),
    ("Zm9v\n", "b64url", {}, "error", "non-alphabet", "offset 4",
     "character U+000A is not in the b64url alphabet (RFC 4648 Sections 3.3, 4, 5); --allow-line-breaks skips CR and LF"),
    ("6=", "b16", {}, "error", "non-alphabet", "offset 1",
     "character U+003D is not in the b16 alphabet (RFC 4648 Sections 3.3, 8); b16 has no padding"),
    ("M\u0131======", "b32", {}, "error", "non-alphabet", "offset 1",
     "character U+0131 is not in the b32 alphabet (RFC 4648 Sections 3.3, 6)"),
    ("Zm=9", "b64", {}, "error", "misplaced-padding", "offset 2",
     '"=" comes before the end of the data; padding goes only at the end (RFC 4648 Sections 3.2, 4)'),
    ("C\nO======", "b32hex", {"allow_line_breaks": True}, "info", "line-break", "input",
     "skipped 1 CR or LF characters because of --allow-line-breaks (RFC 4648 Sections 3.1, 3.3)"),
    ("666f", "b16", {}, "info", "lowercase", "offset 3",
     "1 lowercase letters; b16 is case-insensitive and its canonical form is uppercase (RFC 4648 Section 8)"),
    ("mzxw6===", "b32", {"strict_case": True}, "error", "lowercase", "offset 0",
     "4 lowercase letters; b32 is case-insensitive and its canonical form is uppercase (RFC 4648 Section 6); "
     "--strict-case rejects them (RFC 4648 Section 12)"),
    ("co======", "b32hex", {}, "info", "lowercase", "offset 0",
     "2 lowercase letters; b32hex is case-insensitive and its canonical form is uppercase "
     "(RFC 4648 Sections 6, 7)"),
    ("MZXW6Y==", "b32", {}, "error", "impossible-length", "input",
     "6 data characters is 6 modulo 8, which no b32 encoding has (RFC 4648 Section 6)"),
    ("666", "b16", {}, "error", "impossible-length", "input",
     "3 data characters is 1 modulo 2, which no b16 encoding has (RFC 4648 Section 8)"),
    ("Zg", "b64", {}, "error", "missing-padding", "input",
     '2 data characters need 2 "=" pad characters; use --no-pad only when the referring specification drops '
     "padding (RFC 4648 Section 3.2)"),
    ("MZXQ==", "b32", {}, "error", "short-padding", "input",
     '2 "=" pad characters, but 4 data characters need 4 (RFC 4648 Sections 3.2, 6)'),
    ("Zm9v=", "b64url", {}, "error", "excess-padding", "input",
     '1 "=" pad characters, but 4 data characters need 0 (RFC 4648 Sections 3.2, 4, 5)'),
    ("Zg==", "b64url", {"no_pad": True}, "error", "unexpected-padding", "input",
     '2 "=" pad characters, but --no-pad was given'),
    ("Zh==", "b64", {}, "error", "nonzero-pad-bits", "offset 1",
     "the last data character has 4 unused low bits that are not all zero, so this is not the canonical "
     "encoding (RFC 4648 Section 3.5)"),
    ("MZXW6YR=", "b32", {}, "error", "nonzero-pad-bits", "offset 6",
     "the last data character has 3 unused low bits that are not all zero, so this is not the canonical "
     "encoding (RFC 4648 Section 3.5)"),
]


class RulesTests(unittest.TestCase):
    def test_rfc_vectors_clean(self):
        for variant, data, text in VECTORS:
            with self.subTest(variant=variant, text=text):
                report = run(text, variant)
                self.assertEqual(report.findings, ())
                self.assertEqual(report.octets, data)
                self.assertEqual(report.canonical, text)
                self.assertEqual(report.characters, len(text))
                self.assertEqual(report.data + report.padding, len(text))

    def test_finding_table(self):
        self.assertEqual(len(CASES), 51)
        for text, variant, options, expected, summary in CASES:
            with self.subTest(text=text, variant=variant, options=options):
                report = run(text, variant, **options)
                self.assertEqual(codes(report), expected)
                self.assertEqual((report.data, report.padding, report.octets, report.canonical), summary)
                self.assertEqual(report.variant, variant)
                self.assertEqual(report.characters, len(text))

    def test_messages(self):
        seen = set()
        for text, variant, options, severity, code, where, message in MESSAGES:
            with self.subTest(code=code, text=text):
                report = run(text, variant, **options)
                self.assertIn(rules.Finding(severity, code, where, message), report.findings)
                seen.add(code)
        self.assertEqual(seen, set(rules.CODES))

    def test_every_code_is_covered(self):
        self.assertEqual(len(rules.CODES), 10)
        self.assertEqual(list(rules.CODES), sorted(rules.CODES))
        seen = set()
        for text, variant, options, expected, summary in CASES:
            seen.update(code for severity, code, where in expected)
        self.assertEqual(seen, set(rules.CODES))

    def test_pad_bit_spellings(self):
        b64 = codec.VARIANTS["b64"].alphabet
        reports = [run("Z" + ch + "==", "b64") for ch in b64]
        self.assertEqual(sum(1 for r in reports if r.octets == b"f"), 16)
        self.assertEqual([r.canonical for r in reports if r.octets == b"f"], ["Zg=="] * 16)
        self.assertEqual(sum(1 for r in reports if r.findings == ()), 64 // 16)
        clean_f = [ch for ch, r in zip(b64, reports) if r.octets == b"f" and r.findings == ()]
        self.assertEqual(clean_f, ["g"])
        b32 = codec.VARIANTS["b32"].alphabet
        reports = [run("M" + ch + "======", "b32") for ch in b32]
        self.assertEqual([ch for ch, r in zip(b32, reports) if r.octets == b"f"], ["Y", "Z", "2", "3"])
        self.assertEqual([ch for ch, r in zip(b32, reports) if r.findings == ()],
                         ["A", "E", "I", "M", "Q", "U", "Y", "4"])
        self.assertEqual([ch for ch, r in zip(b32, reports) if r.findings == () and r.octets == b"f"], ["Y"])
        self.assertEqual(run("Zm8=", "b64").findings, ())
        self.assertEqual(run("Zm9=", "b64").octets, run("Zm8=", "b64").octets)

    def test_listing_cap(self):
        self.assertEqual(rules.LIST_CAP, 20)
        report = run("!" * 25, "b64")
        self.assertEqual(len(report.findings), 21)
        self.assertEqual(report.findings[19].where, "offset 19")
        self.assertEqual(report.findings[20], rules.Finding(
            "error", "non-alphabet", "input", "5 more non-alphabet findings are not listed"))
        report = run("=" * 22 + "A", "b64")
        self.assertEqual(report.findings[-1], rules.Finding(
            "error", "misplaced-padding", "input", "2 more misplaced-padding findings are not listed"))
        report = run("A" * 1048576, "b64")
        self.assertEqual((report.findings, len(report.octets)), ((), 786432))
        report = run("!" * 1048576, "b64")
        self.assertEqual(len(report.findings), 21)

    def test_auto(self):
        cases = [
            ("ZmZm", {}, ["b64", "b64url"]),
            ("", {}, ["b16", "b32", "b32hex", "b64", "b64url"]),
            ("666F", {}, ["b16", "b64", "b64url"]),
            ("666f", {}, ["b16", "b64", "b64url"]),
            ("CPNG====", {}, ["b32hex"]),
            ("666f", {"strict_case": True}, ["b64", "b64url"]),
            ("MY======", {}, ["b32"]),
            ("Zg", {}, []),
            ("Zg", {"no_pad": True}, ["b64", "b64url"]),
            ("-_8=", {}, ["b64url"]),
            ("+/8=", {}, ["b64"]),
            ("Zh==", {}, []),
        ]
        for text, options, valid in cases:
            with self.subTest(text=text, options=options):
                self.assertEqual(rules.auto(text, **options), valid)

    def test_random_canonical_strings_are_clean(self):
        rng = random.Random(3548)
        for _ in range(300):
            data = bytes(rng.randrange(256) for _ in range(rng.randrange(33)))
            for variant in codec.NAMES:
                text = codec.encode(data, codec.VARIANTS[variant])
                report = run(text, variant)
                self.assertEqual((report.findings, report.octets, report.canonical), ((), data, text))
                bare = run(text.rstrip("="), variant, no_pad=True)
                self.assertEqual((bare.findings, bare.octets), ((), data))

    def test_sort_order(self):
        report = run("zg==!", "b16")
        self.assertEqual([f.severity for f in report.findings], ["error"] * 5)
        report = run("mzxw6ytboi", "b32")
        self.assertEqual(codes(report), [("error", "missing-padding", "input"), ("info", "lowercase", "offset 0")])
        report = run("mzxw6ytboi", "b32", strict_case=True)
        self.assertEqual(codes(report), [("error", "lowercase", "offset 0"), ("error", "missing-padding", "input")])


if __name__ == "__main__":
    unittest.main()
