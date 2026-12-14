"""Prints the result JSON object found in a load tool's log.

    python3 -I bench/lib/jsonblock.py LOG > RESULT.json

The tools print their result as indented JSON: a line that is exactly "{"
through the line that is exactly "}", every line between indented. The Pod
log merges stdout and stderr, so a tool's own messages can land between the
lines of that block (fortio's "Successfully wrote ... bytes" does); lines in
the block that are not indented are those messages and are dropped. The
last block that parses wins. Exit 1 when there is none.
"""

import json
import re
import sys

# fortio's own line on stderr, which can land in the middle of a JSON line
# (its JSON carries the payload, long enough for the writes to interleave).
FORTIO_NOTE = re.compile(r"Successfully wrote \d+ bytes of Json data to stdout\n?")


def main(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = FORTIO_NOTE.sub("", f.read()).splitlines()
    found = None
    i = 0
    while i < len(lines):
        if lines[i] == "{":
            for j in range(i + 1, len(lines)):
                if lines[j] == "}":
                    body = [x for x in lines[i + 1:j] if x[:1] in (" ", "\t")]
                    try:
                        found = json.loads("\n".join(["{"] + body + ["}"]))
                    except ValueError:
                        pass
                    i = j
                    break
        i += 1
    if not isinstance(found, dict):
        return 1
    json.dump(found, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
