"""Command line entry point."""
import argparse
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional

from . import __version__
from .cases import DEFAULT_BODY
from .report import FORMATS
from .runner import ProbeError, run
from .schemes import SCHEMES, GenericHmac


def parse_header(value: str) -> "tuple[str, str]":
    name, separator, content = value.partition(":")
    if not separator or not name.strip() or "\n" in value or "\r" in value:
        raise argparse.ArgumentTypeError("expected 'Name: value'")
    return name.strip(), content.strip()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sigprobe",
        description="Check that a webhook endpoint rejects forged, tampered and stale deliveries.",
        epilog="The secret is read from an environment variable, never from the command line, so it does not end "
               "up in shell history or process lists. Exit codes: 0 all good, 1 failures, 2 no conclusion.")
    parser.add_argument("url")
    parser.add_argument("--scheme", required=True, choices=sorted(SCHEMES))
    parser.add_argument("--secret-env", default="SIGPROBE_SECRET", metavar="NAME",
                        help="environment variable that holds the signing secret (default: %(default)s)")
    parser.add_argument("--body", type=Path, metavar="FILE", help="payload to send instead of the built-in one")
    parser.add_argument("--header", type=parse_header, action="append", default=[], metavar="'NAME: VALUE'",
                        help="extra request header, repeatable")
    parser.add_argument("--allow-host", action="append", default=[], metavar="HOST",
                        help="permit a host other than this machine, repeatable")
    parser.add_argument("--timeout", type=float, default=10.0, metavar="SECONDS")
    parser.add_argument("--format", choices=sorted(FORMATS), default="text")
    parser.add_argument("--output", type=Path, metavar="FILE", help="write the report to a file")
    parser.add_argument("--strict", action="store_true", help="treat warnings as failures")
    parser.add_argument("--version", action="version", version=f"sigprobe {__version__}")
    generic = parser.add_argument_group("options for --scheme hmac")
    generic.add_argument("--signature-header", default="X-Signature", metavar="NAME")
    generic.add_argument("--algorithm", choices=GenericHmac.ALGORITHMS, default="sha256")
    generic.add_argument("--encoding", choices=("hex", "base64"), default="hex")
    generic.add_argument("--prefix", default="", help="text before the signature, for example 'sha256='")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    secret = os.environ.get(args.secret_env, "")
    if not secret:
        print(f"sigprobe: set the signing secret in the {args.secret_env} environment variable", file=sys.stderr)
        return 2
    scheme = (GenericHmac(args.signature_header, args.algorithm, args.encoding, args.prefix)
              if args.scheme == "hmac" else SCHEMES[args.scheme]())
    headers: Dict[str, str] = dict(args.header)
    try:
        body = args.body.read_bytes() if args.body else DEFAULT_BODY
        report = run(args.url, scheme, secret, body=body, headers=headers,
                     allowed_hosts=args.allow_host, timeout=args.timeout)
        text = FORMATS[args.format](report)
        if args.output:
            args.output.write_text(text + "\n", encoding="utf-8")
        else:
            print(text)
    except (ProbeError, OSError) as error:
        print(f"sigprobe: {error}", file=sys.stderr)
        return 2
    return 0 if report.ok and not (args.strict and report.warnings) else 1
