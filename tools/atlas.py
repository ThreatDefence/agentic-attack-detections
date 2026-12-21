#!/usr/bin/env python3
"""The MITRE ATLAS release the `atlas.aml.tNNNN` tags on Sigma rules are checked against, pinned in tools/atlas-techniques.json.

    python3 tools/atlas.py                             # print the pinned version and its size
    python3 tools/atlas.py --update ATLAS-latest.yaml  # rewrite tools/atlas-techniques.json from the release file in
                                                       # https://github.com/mitre-atlas/atlas-data/tree/main/dist

ATLAS moves and removes ids between its monthly releases, so tools/validate.py fails a tag that is not in the pinned one.
"""
import argparse
import json
import sys
from pathlib import Path

DATA = Path(__file__).resolve().parent / "atlas-techniques.json"


def load():
    return json.loads(DATA.read_text(encoding="utf-8"))


def problems(tags):
    """[(tag name, why)] for each tag name in the atlas namespace, such as aml.t0081, that is not a pinned technique."""
    pinned = load()
    return [(t, f"not a technique in ATLAS {pinned['version']}") for t in sorted(set(tags)) if t.upper() not in pinned["techniques"]]


def update(path):
    import yaml
    d = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    names = {i: t["name"] for i, t in sorted(d["techniques"].items())}
    ver = d["collection"]["version"]
    out = {
        "version": ver,
        "source": f"https://github.com/mitre-atlas/atlas-data/blob/main/dist/v6/ATLAS-{ver}.yaml",
        # a sub-technique is AML.T0016.002, and its parent AML.T0016
        "techniques": {i: f"{names[i.rsplit('.', 1)[0]]}: {n}" if i.count(".") == 2 else n for i, n in names.items()},
    }
    DATA.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--update", metavar="FILE", help="rewrite the pinned table from an ATLAS release file")
    args = ap.parse_args()
    if args.update:
        update(args.update)
    pinned = load()
    print(f"ATLAS {pinned['version']}: {len(pinned['techniques'])} techniques")


if __name__ == "__main__":
    sys.exit(main())
