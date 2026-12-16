"""Command-line interface for breachguard."""

import argparse
import getpass

from .breach import BreachCheckError, check_breach
from .strength import evaluate


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="breachguard",
        description="Check password strength and whether it appears in known data breaches.",
    )
    parser.add_argument("--offline", action="store_true",
                        help="Only run the strength check (no network request).")
    args = parser.parse_args(argv)

    # Prompted with hidden input so it never lands in shell history.
    password = getpass.getpass("Password to check (input hidden): ")

    result = evaluate(password)
    print(f"\nStrength: {result['label']} (~{result['entropy_bits']} bits)")
    for tip in result["feedback"]:
        print(f"  - {tip}")

    if args.offline:
        return 0

    try:
        count = check_breach(password)
    except BreachCheckError as exc:
        print(f"\n{exc}")
        return 2

    if count:
        print(f"\nBREACHED: found {count:,} times in known breaches. Do not use it.")
        return 1
    print("\nNot found in known breaches. (This is not a guarantee it is safe.)")
    return 0
