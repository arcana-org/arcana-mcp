"""Build an optional offline schema index from Arcana RFC 9595 SID files."""

import gzip
import json
import sys
from pathlib import Path


def build(root):
    result = {}
    for path in sorted((root / "share/yang").glob("*.sid")):
        schema = json.loads(path.read_text())["ietf-sid-file:sid-file"]
        name = schema["module-name"] + "@" + schema["module-revision"]
        if name in result:
            raise ValueError(f"Duplicate module revision: {name}")
        result[name] = sorted(
            item["identifier"] for item in schema["item"]
            if item["namespace"] == "data"
        )
    if not result:
        raise ValueError("No SID files found")
    return gzip.compress(json.dumps(result, separators=(",", ":")).encode(), mtime=0)


if __name__ == "__main__":
    Path(sys.argv[2]).write_bytes(build(Path(sys.argv[1])))
