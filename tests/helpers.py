import os

from base_enc_check import rules

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SAMPLES = os.path.join(ROOT, "samples")
PACKAGE = os.path.join(ROOT, "base_enc_check")

# RFC 4648 Section 10, all 28 rows, typed by hand. The inputs are ASCII text
# written as octets (Verified erratum 5855).
VECTORS = (
    ("b64", b"", ""),
    ("b64", b"f", "Zg=="),
    ("b64", b"fo", "Zm8="),
    ("b64", b"foo", "Zm9v"),
    ("b64", b"foob", "Zm9vYg=="),
    ("b64", b"fooba", "Zm9vYmE="),
    ("b64", b"foobar", "Zm9vYmFy"),
    ("b32", b"", ""),
    ("b32", b"f", "MY======"),
    ("b32", b"fo", "MZXQ===="),
    ("b32", b"foo", "MZXW6==="),
    ("b32", b"foob", "MZXW6YQ="),
    ("b32", b"fooba", "MZXW6YTB"),
    ("b32", b"foobar", "MZXW6YTBOI======"),
    ("b32hex", b"", ""),
    ("b32hex", b"f", "CO======"),
    ("b32hex", b"fo", "CPNG===="),
    ("b32hex", b"foo", "CPNMU==="),
    ("b32hex", b"foob", "CPNMUOG="),
    ("b32hex", b"fooba", "CPNMUOJ1"),
    ("b32hex", b"foobar", "CPNMUOJ1E8======"),
    ("b16", b"", ""),
    ("b16", b"f", "66"),
    ("b16", b"fo", "666F"),
    ("b16", b"foo", "666F6F"),
    ("b16", b"foob", "666F6F62"),
    ("b16", b"fooba", "666F6F6261"),
    ("b16", b"foobar", "666F6F626172"),
)


def codes(report):
    return [(f.severity, f.code, f.where) for f in report.findings]


def run(text, variant, **options):
    return rules.check(text, variant, **options)
