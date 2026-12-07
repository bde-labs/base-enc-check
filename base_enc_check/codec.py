from typing import NamedTuple


class Variant(NamedTuple):
    name: str
    alphabet: str
    bits: int
    quantum: int
    pads: bool
    folds_case: bool
    section: str


PAD = "="
NAMES = ("b16", "b32", "b32hex", "b64", "b64url")
VARIANTS = {
    "b16": Variant("b16", "0123456789ABCDEF", 4, 2, False, True, "8"),
    "b32": Variant("b32", "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 5, 8, True, True, "6"),
    "b32hex": Variant("b32hex", "0123456789ABCDEFGHIJKLMNOPQRSTUV", 5, 8, True, True, "7"),
    "b64": Variant("b64", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", 6, 4, True, False, "4"),
    "b64url": Variant("b64url", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", 6, 4, True, False, "5"),
}


def fold(ch, variant):
    if ch in variant.alphabet:
        return ch
    if variant.folds_case and "a" <= ch <= "z":
        candidate = chr(ord(ch) - 32)
        if candidate in variant.alphabet:
            return candidate
    return None


def decode(chars, variant):
    value = 0
    bits = 0
    output = bytearray()
    for ch in chars:
        value = (value << variant.bits) | variant.alphabet.index(ch)
        bits += variant.bits
        if bits >= 8:
            bits -= 8
            output.append((value >> bits) & 255)
            value &= (1 << bits) - 1
    return bytes(output), bits, value


def required_padding(n, variant):
    return (variant.quantum - n % variant.quantum) % variant.quantum if variant.pads else 0


def encode(data, variant, pad=True):
    value = 0
    bits = 0
    output = []
    for byte in data:
        value = (value << 8) | byte
        bits += 8
        while bits >= variant.bits:
            bits -= variant.bits
            output.append(variant.alphabet[(value >> bits) & ((1 << variant.bits) - 1)])
        value &= (1 << bits) - 1
    if bits:
        output.append(variant.alphabet[value << (variant.bits - bits)])
    if pad:
        output.extend(PAD * required_padding(len(output), variant))
    return "".join(output)
