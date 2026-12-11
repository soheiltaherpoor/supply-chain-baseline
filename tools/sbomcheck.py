"""Gate a CycloneDX JSON SBOM before it is attested.

An SBOM that is empty, or whose components cannot be identified, gives a
false sense of coverage, and a scanner fed by it misses things quietly.
"""
import argparse
import json
import re
import sys

# Components that legitimately have no version or purl.
NOT_PACKAGES = {"file", "data", "operating-system", "device", "machine-learning-model"}


def licence_tokens(component):
    """Every licence id, name or expression word on a component, lower-cased."""
    tokens = set()
    for entry in component.get("licenses") or []:
        for value in (entry.get("expression"), *(entry.get("license") or {}).values()):
            if isinstance(value, str):
                # shortcut: splits expressions on words, so "GPL-3.0-only WITH exception" yields several tokens
                tokens.update(t.lower() for t in re.split(r"[\s()]+", value) if t)
    return tokens


def check(bom, min_components=1, deny=()):
    if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX":
        return ["not a CycloneDX document"]
    problems = []
    if not bom.get("specVersion"):
        problems.append("specVersion is missing")
    components = bom.get("components") or []
    if len(components) < min_components:
        problems.append("%d components, expected at least %d" % (len(components), min_components))
    denied = {d.lower() for d in deny}
    for component in components:
        name = component.get("name") or "<unnamed>"
        if not component.get("name"):
            problems.append("a component has no name")
        if component.get("type") not in NOT_PACKAGES:
            for field in ("version", "purl"):
                if not component.get(field):
                    problems.append("%s has no %s" % (name, field))
        for token in sorted(licence_tokens(component) & denied):
            problems.append("%s uses denied licence %s" % (name, token))
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("sbom")
    parser.add_argument("--min-components", type=int, default=1)
    parser.add_argument("--deny-license", action="append", default=[], metavar="ID")
    args = parser.parse_args(argv)
    try:
        with open(args.sbom, encoding="utf-8") as handle:
            bom = json.load(handle)
    except (OSError, ValueError) as err:
        print("cannot read %s: %s" % (args.sbom, err), file=sys.stderr)
        return 2
    problems = check(bom, args.min_components, args.deny_license)
    for problem in problems:
        print("FAIL: " + problem)
    if not problems:
        print("ok: %d components" % len(bom.get("components") or []))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
