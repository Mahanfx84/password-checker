"""Command-line interface for the password checker."""

from __future__ import annotations

import argparse
import getpass
import json
import sys

from .checker import check_password, pwned_count

COLORS = ("\033[91m", "\033[91m", "\033[93m", "\033[92m", "\033[92m")
RESET = "\033[0m"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="password-checker",
        description="Check how strong a password is. Input is hidden and never stored.",
    )
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    parser.add_argument("--pwned", action="store_true",
                        help="also check Have I Been Pwned (only a 5-char hash prefix is sent)")
    parser.add_argument("--no-color", action="store_true", help="disable colored output")
    return parser


def render(result, pwned: int | None, color: bool) -> str:
    bar = "#" * (result.score + 1) + "-" * (4 - result.score)
    label = f"{COLORS[result.score]}{result.label}{RESET}" if color else result.label
    lines = [
        f"Strength : [{bar}] {label} ({result.score}/4)",
        f"Length   : {result.password_length} characters",
        f"Entropy  : ~{result.entropy_bits:.1f} bits",
        f"Cracking : {result.crack_time} (offline, 10 billion guesses/sec)",
    ]
    if pwned is not None:
        lines.append(f"Breaches : seen {pwned:,} times" if pwned else "Breaches : not found in known breaches")
    for w in result.warnings:
        lines.append(f"  ! {w}")
    for s in result.suggestions:
        lines.append(f"  * {s}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if sys.stdin.isatty():
        password = getpass.getpass("Password: ")
    else:
        password = sys.stdin.readline().rstrip("\n")

    if not password:
        print("No password given.", file=sys.stderr)
        return 1

    result = check_password(password)

    pwned = None
    if args.pwned:
        try:
            pwned = pwned_count(password)
        except OSError as exc:
            print(f"Could not reach Have I Been Pwned: {exc}", file=sys.stderr)
        if pwned:
            result.score = 0
            result.label = "Very weak"
            result.warnings.insert(0, "This password has appeared in data breaches. Do not use it.")

    if args.json:
        data = result.to_dict()
        if pwned is not None:
            data["breach_count"] = pwned
        print(json.dumps(data, indent=2))
    else:
        print(render(result, pwned, color=not args.no_color and sys.stdout.isatty()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
