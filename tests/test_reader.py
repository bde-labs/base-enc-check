import io
import unittest

from base_enc_check import reader


class FakeOpener:
    def __init__(self, result):
        self.result = result
        self.calls = []

    def __call__(self, path, mode="r"):
        self.calls.append((path, mode))
        if isinstance(self.result, Exception):
            raise self.result
        return io.BytesIO(self.result)


class ReaderTests(unittest.TestCase):
    def test_file_text_table(self):
        cases = [
            (b"", ""),
            (b"\n", ""),
            (b"\r\n", ""),
            (b"Zg==", "Zg=="),
            (b"Zg==\n", "Zg=="),
            (b"Zg==\r\n", "Zg=="),
            (b"Zg==\n\n", "Zg==\n"),
            (b"Zg==\r", "Zg==\r"),
            (b"Zg\n==\n", "Zg\n=="),
            (b"Z\xe9==\n", "Z\u00e9=="),
            (b"\x00\xff", "\x00\u00ff"),
        ]
        for data, text in cases:
            with self.subTest(data=data):
                self.assertEqual(reader.file_text(data), text)

    def test_read_file_and_errors(self):
        opener = FakeOpener(b"Zg==\n")
        self.assertEqual(reader.read_file("a.txt", opener), "Zg==")
        self.assertEqual(opener.calls, [("a.txt", "rb")])
        full = "A" * reader.MAX_BYTES
        for data in (full.encode("ascii"), full.encode("ascii") + b"\n", full.encode("ascii") + b"\r\n"):
            with self.subTest(size=len(data)):
                self.assertEqual(reader.read_file("max", FakeOpener(data)), full)
        self.assertEqual(reader.MAX_BYTES, 1048576)
        self.assertFalse(issubclass(reader.InputError, ValueError))
        cases = [
            ("big", FakeOpener(b"A" * (reader.MAX_BYTES + 1)),
             'the file "big" has more than 1048576 bytes before its final line break'),
            ("big2", FakeOpener(b"A" * (reader.MAX_BYTES + 1) + b"\n"),
             'the file "big2" has more than 1048576 bytes before its final line break'),
            ("big3", FakeOpener(b"A" * reader.MAX_BYTES + b"\n\n"),
             'the file "big3" has more than 1048576 bytes before its final line break'),
            ("gone", FakeOpener(OSError("x")), 'cannot read the file "gone"'),
            ("bad", FakeOpener(ValueError("x")), 'cannot read the file "bad"'),
            ('q"\u00e9', FakeOpener(OSError("x")), 'cannot read the file "q\\"\\u00e9"'),
        ]
        for path, fake, reason in cases:
            with self.subTest(path=path):
                with self.assertRaises(reader.InputError) as ctx:
                    reader.read_file(path, fake)
                self.assertEqual(ctx.exception.reason, reason)
        self.assertEqual(reader.string_text("A" * reader.MAX_BYTES), "A" * reader.MAX_BYTES)
        with self.assertRaises(reader.InputError) as ctx:
            reader.string_text("A" * (reader.MAX_BYTES + 1))
        self.assertEqual(ctx.exception.reason, "the string is longer than 1048576 characters")


if __name__ == "__main__":
    unittest.main()
