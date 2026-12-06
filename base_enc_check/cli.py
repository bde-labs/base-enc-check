import argparse
import contextlib
import json
import sys

from . import codec, reader, rules

PROG = "base-enc-check"
DESCRIPTION = "Check that one base16, base32, base32hex, base64 or base64url string uses the strict, canonical RFC 4648 encoding."


def parser():
    common = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    common.add_argument("string", nargs="?", metavar="STRING")
    common.add_argument("--file", metavar="FILE")
    common.add_argument("--allow-line-breaks", action="store_true")
    common.add_argument("--strict-case", action="store_true")
    common.add_argument("--no-pad", action="store_true")
    root = argparse.ArgumentParser(prog=PROG, description=DESCRIPTION, allow_abbrev=False)
    sub = root.add_subparsers(dest="command", required=True)
    for name in ("check", "canon", "decode"):
        p = sub.add_parser(name, parents=[common], allow_abbrev=False)
        if name == "check":
            group = p.add_mutually_exclusive_group(required=True)
            group.add_argument("--variant", choices=codec.NAMES)
            group.add_argument("--auto", action="store_true")
            p.add_argument("--json", action="store_true")
        else:
            p.add_argument("--variant", choices=codec.NAMES, required=True)
    return root


def main(argv=None, stdout=None, stderr=None, opener=open):
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            args = parser().parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 2
    try:
        if (args.string is None) == (args.file is None):
            raise reader.InputError("give exactly one of STRING or --file")
        text = reader.read_file(args.file, opener) if args.file is not None else reader.string_text(args.string)
    except reader.InputError as exc:
        print("%s: error: %s" % (PROG, exc.reason), file=stderr)
        return 2
    options = dict(allow_line_breaks=args.allow_line_breaks, strict_case=args.strict_case, no_pad=args.no_pad)
    if args.command == "check" and args.auto:
        valid = rules.auto(text, **options)
        result = "PASS" if valid else "FAIL"
        if args.json:
            obj = dict(command="check", file=args.file, result=result, valid=valid, variant="auto")
            print(json.dumps(obj, sort_keys=True, ensure_ascii=True, indent=2), file=stdout)
        else:
            print("valid: " + (" ".join(valid) if valid else "none"), file=stdout)
            print("check: %s (%d of 5 variants have no errors)" % (result, len(valid)), file=stdout)
        return 0 if valid else 1
    report = rules.check(text, args.variant, **options)
    errors = rules.count(report, "error")
    infos = rules.count(report, "info")
    result = "FAIL" if errors else "PASS"
    if args.command == "check" and args.json:
        obj = dict(bytes=len(report.octets) if report.octets is not None else None, canonical=report.canonical, characters=report.characters, command="check", data=report.data, errors=errors, file=args.file, findings=[f._asdict() for f in report.findings], infos=infos, padding=report.padding, result=result, variant=report.variant)
        print(json.dumps(obj, sort_keys=True, ensure_ascii=True, indent=2), file=stdout)
    elif args.command == "check" or (args.command == "canon" and report.canonical is None) or (args.command == "decode" and errors):
        for finding in report.findings:
            print("%s: %s: %s: %s" % finding, file=stdout)
        if args.command == "check":
            size = str(len(report.octets)) if report.octets is not None else "-"
            print("summary: variant=%s characters=%d data=%d padding=%d bytes=%s" % (report.variant, report.characters, report.data, report.padding, size), file=stdout)
            if report.canonical is not None and report.canonical != text:
                print("canonical: " + (report.canonical or "(empty)"), file=stdout)
            print("check: %s (%d errors, %d info)" % (result, errors, infos), file=stdout)
        else:
            print("%s: REFUSED (%d errors, %d info)" % (args.command, errors, infos), file=stdout)
            return 1
    else:
        print(report.canonical if args.command == "canon" else report.octets.hex(), file=stdout)
        return 0
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
