from typing import NamedTuple, Optional, Tuple

from . import codec


class Finding(NamedTuple):
    severity: str
    code: str
    where: str
    message: str


class Report(NamedTuple):
    variant: str
    characters: int
    data: int
    padding: int
    octets: Optional[bytes]
    canonical: Optional[str]
    findings: Tuple[Finding, ...]


LIST_CAP = 20
CODES = ("excess-padding", "impossible-length", "line-break", "lowercase", "misplaced-padding", "missing-padding", "non-alphabet", "nonzero-pad-bits", "short-padding", "unexpected-padding")
REF = {"b16": "8", "b32": "6", "b32hex": "6, 7", "b64": "4", "b64url": "4, 5"}


def cite(*parts):
    joined = ", ".join(parts)
    return "RFC 4648 Section%s %s" % ("s" if "," in joined else "", joined)


def count(report, severity):
    return sum(f.severity == severity for f in report.findings)


def check(text, variant, allow_line_breaks=False, strict_case=False, no_pad=False):
    v = codec.VARIANTS[variant]
    ref = REF[variant]
    last_alpha = -1
    for i, ch in enumerate(text):
        if codec.fold(ch, v) is not None:
            last_alpha = i
    findings = []
    totals = {"non-alphabet": 0, "misplaced-padding": 0}
    data = []
    padding = breaks = lowercase = 0
    first_lower = last_data = -1
    for i, ch in enumerate(text):
        if allow_line_breaks and ch in "\r\n":
            breaks += 1
            continue
        if v.pads and ch == "=":
            if i < last_alpha:
                code = "misplaced-padding"
                totals[code] += 1
                if totals[code] <= LIST_CAP:
                    findings.append(Finding("error", code, "offset %d" % i, '"=" comes before the end of the data; padding goes only at the end (%s)' % cite("3.2", ref)))
            else:
                padding += 1
            continue
        folded = codec.fold(ch, v)
        if folded is None:
            code = "non-alphabet"
            totals[code] += 1
            if totals[code] <= LIST_CAP:
                message = "character U+%04X is not in the %s alphabet (%s)" % (ord(ch), variant, cite("3.3", ref))
                if ch in "\r\n":
                    message += "; --allow-line-breaks skips CR and LF"
                if ch == "=" and variant == "b16":
                    message += "; b16 has no padding"
                findings.append(Finding("error", code, "offset %d" % i, message))
            continue
        data.append(folded)
        last_data = i
        if folded != ch:
            if not lowercase:
                first_lower = i
            lowercase += 1
    for code in ("non-alphabet", "misplaced-padding"):
        if totals[code] > LIST_CAP:
            findings.append(Finding("error", code, "input", "%d more %s findings are not listed" % (totals[code] - LIST_CAP, code)))
    if breaks:
        findings.append(Finding("info", "line-break", "input", "skipped %d CR or LF characters because of --allow-line-breaks (RFC 4648 Sections 3.1, 3.3)" % breaks))
    if lowercase:
        message = "%d lowercase letters; %s is case-insensitive and its canonical form is uppercase (%s)" % (lowercase, variant, cite(ref))
        if strict_case:
            message += "; --strict-case rejects them (RFC 4648 Section 12)"
        findings.append(Finding("error" if strict_case else "info", "lowercase", "offset %d" % first_lower, message))
    octets = canonical = None
    n = len(data)
    if not any(totals.values()):
        decoded, bits, value = codec.decode(data, v)
        if bits >= v.bits:
            findings.append(Finding("error", "impossible-length", "input", "%d data characters is %d modulo %d, which no %s encoding has (%s)" % (n, n % v.quantum, v.quantum, variant, cite(ref))))
        else:
            need = codec.required_padding(n, v)
            code = message = None
            if no_pad and padding:
                code, message = "unexpected-padding", '%d "=" pad characters, but --no-pad was given' % padding
            elif not no_pad and padding == 0 and need:
                code, message = "missing-padding", '%d data characters need %d "=" pad characters; use --no-pad only when the referring specification drops padding (RFC 4648 Section 3.2)' % (n, need)
            elif not no_pad and padding != need:
                code = "short-padding" if padding < need else "excess-padding"
                message = '%d "=" pad characters, but %d data characters need %d (%s)' % (padding, n, need, cite("3.2", ref))
            if code:
                findings.append(Finding("error", code, "input", message))
            if value:
                findings.append(Finding("error", "nonzero-pad-bits", "offset %d" % last_data, "the last data character has %d unused low bits that are not all zero, so this is not the canonical encoding (RFC 4648 Section 3.5)" % bits))
            octets = decoded
            canonical = codec.encode(octets, v, pad=not no_pad)
    findings.sort(key=lambda f: f.severity != "error")
    return Report(variant, len(text), n, padding, octets, canonical, tuple(findings))


def auto(text, allow_line_breaks=False, strict_case=False, no_pad=False):
    return [name for name in codec.NAMES if not count(check(text, name, allow_line_breaks, strict_case, no_pad), "error")]
