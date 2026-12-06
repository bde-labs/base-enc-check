import base64
import os
import random
import unittest

from base_enc_check import codec
from tests.helpers import PACKAGE, VECTORS

B32_TO_HEX = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", "0123456789ABCDEFGHIJKLMNOPQRSTUV")


def library_encode(variant, data):
    """The standard library is used here only as an independent encoder."""
    if variant == "b16":
        return base64.b16encode(data).decode("ascii")
    if variant == "b32":
        return base64.b32encode(data).decode("ascii")
    if variant == "b32hex":
        return base64.b32encode(data).decode("ascii").translate(B32_TO_HEX)
    if variant == "b64":
        return base64.b64encode(data).decode("ascii")
    return base64.urlsafe_b64encode(data).decode("ascii")


class CodecTests(unittest.TestCase):
    def test_variant_tables(self):
        self.assertEqual(codec.NAMES, ("b16", "b32", "b32hex", "b64", "b64url"))
        self.assertEqual(sorted(codec.VARIANTS), list(codec.NAMES))
        expected = {
            "b16": (16, 4, 2, False, True, "8"),
            "b32": (32, 5, 8, True, True, "6"),
            "b32hex": (32, 5, 8, True, True, "7"),
            "b64": (64, 6, 4, True, False, "4"),
            "b64url": (64, 6, 4, True, False, "5"),
        }
        for name, (size, bits, quantum, pads, folds, section) in expected.items():
            with self.subTest(variant=name):
                v = codec.VARIANTS[name]
                self.assertEqual(v.name, name)
                self.assertEqual(len(v.alphabet), size)
                self.assertEqual(len(set(v.alphabet)), size)
                self.assertEqual((v.bits, v.quantum, v.pads, v.folds_case, v.section),
                                 (bits, quantum, pads, folds, section))
                self.assertNotIn("=", v.alphabet)
        self.assertEqual(codec.VARIANTS["b64"].alphabet[62:], "+/")
        self.assertEqual(codec.VARIANTS["b64url"].alphabet[62:], "-_")
        self.assertEqual(codec.VARIANTS["b32"].alphabet[26:], "234567")
        self.assertEqual(codec.VARIANTS["b32hex"].alphabet[:10], "0123456789")
        self.assertEqual(codec.VARIANTS["b32hex"].alphabet[-1], "V")

    def test_rfc_vectors_encode_decode(self):
        self.assertEqual(len(VECTORS), 28)
        for variant, data, text in VECTORS:
            with self.subTest(variant=variant, data=data):
                v = codec.VARIANTS[variant]
                self.assertEqual(codec.encode(data, v), text)
                octets, left_bits, left_value = codec.decode(text.rstrip("="), v)
                self.assertEqual(octets, data)
                self.assertLess(left_bits, v.bits)
                self.assertEqual(left_value, 0)

    def test_library_agrees_as_encoder(self):
        rng = random.Random(4648)
        for _ in range(400):
            data = bytes(rng.randrange(256) for _ in range(rng.randrange(41)))
            for variant in codec.NAMES:
                v = codec.VARIANTS[variant]
                text = library_encode(variant, data)
                self.assertEqual(codec.encode(data, v), text)
                self.assertEqual(codec.encode(data, v, pad=False), text.rstrip("="))
                self.assertEqual(codec.decode(text.rstrip("="), v)[0], data)

    def test_leftover_bits(self):
        cases = [
            ("b64", "Zg", b"f", 4, 0),
            ("b64", "Zh", b"f", 4, 1),
            ("b64", "Zm8", b"fo", 2, 0),
            ("b64", "Zm9", b"fo", 2, 1),
            ("b64", "Z", b"", 6, 25),
            ("b32", "MY", b"f", 2, 0),
            ("b32", "MZ", b"f", 2, 1),
            ("b32", "MZXQ", b"fo", 4, 0),
            ("b32", "MZXW6", b"foo", 1, 0),
            ("b32", "MZXW6YQ", b"foob", 3, 0),
            ("b32", "M", b"", 5, 12),
            ("b32", "MZX", b"f", 7, 55),
            ("b32", "MZXW6Y", b"foo", 6, 24),
            ("b16", "6", b"", 4, 6),
            ("b16", "66", b"f", 0, 0),
        ]
        for variant, chars, octets, left_bits, left_value in cases:
            with self.subTest(variant=variant, chars=chars):
                self.assertEqual(codec.decode(chars, codec.VARIANTS[variant]), (octets, left_bits, left_value))

    def test_fold_is_ascii_only(self):
        b16 = codec.VARIANTS["b16"]
        b32 = codec.VARIANTS["b32"]
        b64 = codec.VARIANTS["b64"]
        self.assertEqual(codec.fold("a", b16), "A")
        self.assertEqual(codec.fold("F", b16), "F")
        self.assertIsNone(codec.fold("g", b16))
        self.assertEqual(codec.fold("m", b32), "M")
        self.assertIsNone(codec.fold("1", b32))
        self.assertEqual(codec.fold("a", b64), "a")
        for ch in ("\u0131", "\u017f", "\u212a", "\uff21", "\u00e9", "\udce9"):
            with self.subTest(ch="U+%04X" % ord(ch)):
                self.assertIsNone(codec.fold(ch, b16))
                self.assertIsNone(codec.fold(ch, b32))
                self.assertIsNone(codec.fold(ch, b64))

    def test_required_padding(self):
        b32 = codec.VARIANTS["b32"]
        b64 = codec.VARIANTS["b64"]
        self.assertEqual([codec.required_padding(n, b64) for n in range(8)], [0, 3, 2, 1, 0, 3, 2, 1])
        self.assertEqual([codec.required_padding(n, b32) for n in range(9)], [0, 7, 6, 5, 4, 3, 2, 1, 0])
        self.assertEqual(codec.required_padding(3, codec.VARIANTS["b16"]), 0)

    def test_no_library_decoder(self):
        banned = ("b64decode", "b32decode", "b16decode", "b32hexdecode", "b85decode", "a2b_", "binascii",
                  "import base64")
        names = sorted(n for n in os.listdir(PACKAGE) if n.endswith(".py"))
        self.assertEqual(names, ["__init__.py", "__main__.py", "cli.py", "codec.py", "reader.py", "rules.py"])
        for name in names:
            with open(os.path.join(PACKAGE, name), encoding="ascii") as handle:
                source = handle.read()
            for word in banned:
                with self.subTest(file=name, word=word):
                    self.assertNotIn(word, source)


if __name__ == "__main__":
    unittest.main()
