"""Register email-like values from stdin as GitHub Actions log masks."""

import re
import sys

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+")


def mask_commands(tfvars):
    # Preserve discovery order while registering each value only once. Percent
    # signs must be escaped in workflow command data, even in an email address.
    return [
        f"::add-mask::{email.replace('%', '%25')}" for email in dict.fromkeys(EMAIL.findall(tfvars))
    ]


def main():
    for command in mask_commands(sys.stdin.read()):
        print(command)


if __name__ == "__main__":
    main()
