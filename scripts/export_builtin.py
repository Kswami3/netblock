"""Export the two committed DNS blocklists for CI without running either revision."""

import ast
import re
import subprocess
import sys
from pathlib import Path


# Keep the extractor in sync with the four categories consumed by lists.Matcher.
CATEGORIES = {
    "doh_bypass": "DOH_PROVIDERS",
    "social_tracking": "SOCIAL_TRACKING",
    "push_notifications": "PUSH_NOTIFICATIONS",
    "cookie_consent": "COOKIE_CONSENT",
}


def domains(source):
    """Accept only literal data in builtin.py, preserving input order and duplicates."""
    values = {}
    for index, statement in enumerate(ast.parse(source).body):
        match statement:
            case ast.Expr(value=ast.Constant(value=str())) if index == 0:
                continue  # module docstring
            case ast.Assign(targets=[ast.Name(id=name)], value=value) if name not in values:
                values[name] = value
            case _:
                raise ValueError("unexpected statement or repeated assignment in builtin.py")

    if set(values) != {*CATEGORIES.values(), "BUILTIN", "DOH_CANARY", "HEALTH_NAME"}:
        raise ValueError("unexpected declarations in builtin.py")
    # These two constants are used directly by the DNS server, outside the domain lists.
    match values["HEALTH_NAME"], values["DOH_CANARY"]:
        case ast.Constant(value=str()), ast.List(elts=[ast.Constant(value=str())]):
            pass
        case _:
            raise ValueError("unexpected health or canary declaration")

    mapping = values["BUILTIN"]
    if not isinstance(mapping, ast.Dict) or len(mapping.keys) != len(CATEGORIES):
        raise ValueError("expected all four built-in categories")
    seen = set()
    result = []
    for key, ref in zip(mapping.keys, mapping.values, strict=True):
        match key, ref:
            case ast.Constant(value=str(category)), ast.Name(id=var) if CATEGORIES.get(category) == var and category not in seen:
                if values[var].lineno >= mapping.lineno:
                    raise ValueError(f"{var} must be defined before BUILTIN")
                seen.add(category)
            case _:
                raise ValueError("unexpected or repeated category in BUILTIN")
        match values[var]:
            case ast.Call(func=ast.Attribute(value=ast.Constant(value=str(text)), attr="split"), args=[], keywords=[]):
                items = text.split()
            case _:
                raise ValueError(f"{var} must be a literal string with .split()")
        # These are plain domains. A comment marker or filter directive could hide a row.
        if not items or any(not re.fullmatch(r"[A-Za-z0-9.-]+", item) for item in items):
            raise ValueError(f"{var} must contain plain DNS names")
        result.extend(items)
    return result


def export(root, base_sha):
    if not re.fullmatch(r"[0-9a-f]{40}", base_sha) or base_sha == "0" * 40:
        raise ValueError("a full base commit SHA is required")
    # A fresh, exclusive directory refuses a pre-existing symlink or stale output.
    dest = root / ".builtin-check"
    dest.mkdir(mode=0o700)
    for label, revision in (("baseline", base_sha), ("candidate", "HEAD")):
        source = subprocess.check_output(
            ["git", "cat-file", "blob", f"{revision}:netblock/builtin.py"], cwd=root
        )
        rows = domains(source.decode("utf-8"))
        with (dest / f"{label}.txt").open("x", encoding="utf-8", newline="\n") as stream:
            stream.write("\n".join(rows) + "\n")
        print(f"{label}: {len(rows)} built-in DNS entries")


if __name__ == "__main__":
    export(Path.cwd(), sys.argv[1])
