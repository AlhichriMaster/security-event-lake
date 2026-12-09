"""Print only resource actions and counts from Terraform's JSON plan on stdin."""

import json
import re
import sys

STRING_INSTANCE_KEY = re.compile(r'\["(?:[^"\\]|\\.)*"\]')

ACTION_KINDS = {
    ("create",): "create",
    ("update",): "update",
    ("delete",): "delete",
    ("delete", "create"): "replace",
    ("create", "delete"): "replace",
    ("forget",): "forget",
    ("create", "forget"): "replace",
}


def summarize(plan):
    counts = dict.fromkeys(("create", "update", "replace", "delete", "forget"), 0)
    changes = []
    for resource in plan.get("resource_changes", []):
        actions = tuple(resource["change"]["actions"])
        if actions in (("no-op",), ("read",)):
            continue
        counts[ACTION_KINDS[actions]] += 1
        # String instance keys can contain private values, including email
        # addresses. Keep numeric indexes and every resource's separate line.
        address = STRING_INSTANCE_KEY.sub('["<redacted>"]', resource["address"])
        # Keep each address on one line. Read no attribute values, outputs,
        # drift or provider configuration.
        address = "".join(char if char.isprintable() else ascii(char)[1:-1] for char in address)
        changes.append(f"- {address}: {', '.join(actions)}")
    return "\n".join([", ".join(f"{kind}: {count}" for kind, count in counts.items()), *changes])


def main():
    try:
        summary = summarize(json.load(sys.stdin))
    except (ValueError, KeyError, TypeError):
        # Parser exceptions can contain the input. Never echo plan contents.
        print(
            "Cannot summarize Terraform plan: invalid JSON or unsupported resource actions.",
            file=sys.stderr,
        )
        return 1
    print(summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
