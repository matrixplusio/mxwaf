#!/usr/bin/env python3
"""Hand CRS v4.30.0 to coraza-proxy-wasm as inline directives.

The plugin reads files only from the file system compiled into it, which holds
CRS v4.14.0. To compare WAFs on the same rule set, the 4.30.0 rule files are
sent as directives instead, and each `@pmFromFile X.data` is rewritten so the
data travels with the rule: the plugin would otherwise resolve X.data against
its own embedded 4.14.0 copy (different content, or no such file).

The rewrite keeps what the rule matches:
  * a data file none of whose entries contain a space becomes `@pm` with the
    entries space-separated, the same Aho-Corasick matcher Coraza builds for
    `@pmFromFile` (both lower-case the patterns and match ASCII case-blind);
  * a data file with an entry that contains a space cannot, because `@pm`
    splits its argument on spaces ("Mozilla/5.0 (compatible; AppScan;" would
    become "mozilla/5.0", matching every browser). It becomes `@rx` with the
    entries as escaped literals alternated, each ASCII letter written as
    `[aA]` and every other character exactly: the same set of inputs matches,
    through a regular expression instead of Aho-Corasick.

`check` re-reads the generated directives and fails unless they carry exactly
the 4.30.0 rule ids, no file reference is left, and every inlined pattern list
equals its data file's (by SHA-256 of the sorted entries).

Usage:
  crs430.py selftest                      the checks catch broken rewrites
  crs430.py check  <crs-dir>              verify, print a summary
  crs430.py inject <crs-dir> <setup.conf> read a manifest on stdin and replace
                                          the line `- __CRS430_DIRECTIVES__`
                                          with the directives, as a JSON list
"""
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

COMMIT = "e03a4f6dabc7a30ebd8c52c97d28a154f590a48f"
PLACEHOLDER = "__CRS430_DIRECTIVES__"
# The operator may be negated ("!@pmFromFile x.data", as in 951100).
FROM_FILE = re.compile(r'"!?@(?:pmFromFile|pmf) ([^"\s]+)"')
INLINE = re.compile(r'"!?@(pm|rx) ((?:[^"\\]|\\.)*)"')
RULE_ID = re.compile(r"\bid:'?(\d+)")
# Every rule id in a directive, including those of chain links (which have none).


class CheckFailed(Exception):
    pass


def die(msg):
    raise CheckFailed(msg)


def rules_dir(crs):
    crs = Path(crs)
    try:
        head = subprocess.run(["git", "-C", str(crs), "rev-parse", "HEAD"], check=True,
                              capture_output=True, text=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        die(f"{crs} is not a git checkout of coreruleset (run scripts/fetch-crs.sh)")
    if head != COMMIT:
        die(f"{crs} is at {head}, want CRS v4.30.0 {COMMIT}")
    return crs / "rules"


def entries(path):
    """A data file's patterns, read the way Coraza's pmFromFile reads them."""
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(line.lower())
    if not out:
        die(f"{path.name} has no entries")
    return out


def digest(patterns):
    return hashlib.sha256("\n".join(sorted(patterns)).encode()).hexdigest()


def directives(conf):
    """A .conf file split into directives: comment and blank lines dropped,
    continued lines kept together with their line breaks."""
    out, cur = [], []
    for line in conf.read_text(encoding="utf-8").splitlines():
        if not cur and (not line.strip() or line.lstrip().startswith("#")):
            continue
        cur.append(line)
        if not line.endswith("\\"):
            out.append("\n".join(cur))
            cur = []
    if cur:
        die(f"{conf.name} ends inside a continued directive")
    return out


def inline(directive, rules):
    """Replace a data-file reference with the data itself."""
    refs = FROM_FILE.findall(directive)
    if not refs:
        return directive, None
    if len(refs) != 1:
        die(f"more than one data file in one directive: {refs}")
    name = refs[0]
    if " " in name or "/" in name:
        die(f"unexpected data file argument {name!r}")
    data = rules / name
    if not data.is_file():
        die(f"{name} is referenced but not in {rules}")
    patterns = entries(data)
    if any(" " in p for p in patterns):
        # Longest first, so the alternation never stops at a shorter prefix
        # where Aho-Corasick (leftmost-longest) would take the longer entry.
        alts = "|".join(literal(p) for p in sorted(set(patterns), key=lambda p: (-len(p), p)))
        operator = "@rx (?:" + alts + ")"
    else:
        if any(c in p for p in patterns for c in '"\\'):
            die(f"{name} has a quote or backslash; @pm cannot carry it as is")
        operator = "@pm " + " ".join(patterns)
    # Inside a SecLang double-quoted argument only a double quote needs escaping.
    operator = operator.replace('"', '\\"')
    out = directive
    for neg in ("", "!"):
        for op in ("@pmFromFile", "@pmf"):
            out = out.replace(f'"{neg}{op} {name}"', f'"{neg}{operator}"')
    return out, name


def generate(crs):
    rules = rules_dir(crs)
    confs = sorted(rules.glob("*.conf"))
    if not confs:
        die(f"no .conf files in {rules}")
    out, used = [], {}
    for conf in confs:
        for d in directives(conf):
            d, name = inline(d, rules)
            if name:
                used.setdefault(name, 0)
                used[name] += 1
            out.append(d)
    return rules, confs, out, used


# The characters Go's regexp.QuoteMeta escapes: every other byte is literal
# in RE2 syntax as it stands.
META = set("\\.+*?()|[]{}^$")


def literal(s):
    """A pattern as RE2 text matching it the way Coraza's pm does: ASCII
    letters either case (`[aA]`), every other character exactly, so non-ASCII
    entries are not case-folded where pm would not fold them either."""
    out = []
    for c in s:
        if c.isascii() and c.isalpha():
            out.append(f"[{c.lower()}{c.upper()}]")
        elif c in META:
            out.append("\\" + c)
        else:
            out.append(c)
    return "".join(out)


def unquote_seclang(arg):
    """Undo the one escape added for SecLang: a backslash before a quote."""
    return arg.replace('\\"', '"')


def split_literals(body):
    """literal()'d patterns joined by bare '|', back to the patterns."""
    out, cur, i = [], [], 0
    while i < len(body):
        c = body[i]
        if c == "[":
            cls = body[i:i + 4]
            if len(cls) != 4 or cls[3] != "]" or not (cls[1].isascii() and cls[1].islower()) or cls[2] != cls[1].upper():
                die(f"unexpected class {cls!r} at {i} in an inlined @rx")
            cur.append(cls[1])
            i += 4
            continue
        if c == "\\":
            if i + 1 == len(body) or body[i + 1] not in META:
                die(f"unexpected escape at {i} in an inlined @rx")
            cur.append(body[i + 1])
            i += 2
            continue
        if c in META and c != "|":
            die(f"unescaped {c!r} at {i} in an inlined @rx")
        if c == "|":
            out.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    out.append("".join(cur))
    return out


def lower_ascii(s):
    return "".join(c.lower() if c.isascii() else c for c in s)


def behaves_like_pm(key, name, regex, patterns):
    """Compare the inlined @rx with what pm would answer, on each entry as is,
    in other cases and padded, and with one character cut. pm
    matches when a pattern occurs in the input with ASCII letters compared
    case-blind (patterns are already lower case)."""
    rx = re.compile("(?s)" + regex)
    probes = []
    for p in patterns:
        probes.append("<<" + p + ">>")
        probes.append("<<" + p.swapcase() + ">>")
        # Non-ASCII letters in the other case: pm does not fold them.
        probes.append("<<" + "".join(c if c.isascii() else c.swapcase() for c in p) + ">>")
        probes.append("<<" + p.upper() + ">>")
        if len(p) > 1:
            probes.append("<<" + p[: len(p) // 2] + p[len(p) // 2 + 1:] + ">>")
    for probe in probes:
        want = any(p in lower_ascii(probe) for p in patterns)
        if bool(rx.search(probe)) != want:
            die(f"rule {key}: inlined {name} answers {not want} for {probe[:60]!r}, pm would answer {want}")


def check(crs):
    rules, confs, out, used = generate(crs)
    want = set()
    for conf in confs:
        for d in directives(conf):
            want.update(RULE_ID.findall(d))
    got = set()
    for d in out:
        got.update(RULE_ID.findall(d))
    if got != want:
        die(f"rule ids differ: missing {sorted(want - got)[:10]}, extra {sorted(got - want)[:10]}")
    left = [d for d in out if "FromFile" in d or '"@pmf ' in d]
    if left:
        die(f"{len(left)} directive(s) still reference a file")
    referenced = set()
    for conf in confs:
        referenced.update(FROM_FILE.findall(conf.read_text(encoding="utf-8")))
    if referenced != set(used):
        die(f"data files referenced {sorted(referenced)} but inlined {sorted(used)}")
    # Read every inlined list back out of the generated text and compare it
    # with its file: a copy that went wrong anywhere fails here.
    by_rule = {}
    for conf in confs:
        for d in directives(conf):
            m = FROM_FILE.search(d)
            if m:
                ids = RULE_ID.findall(d)
                by_rule[ids[0] if ids else d] = m.group(1)
    checked = 0
    for d in out:
        ids = RULE_ID.findall(d)
        key = ids[0] if ids else d
        if key not in by_rule:
            continue
        name = by_rule[key]
        m = INLINE.search(d)
        if not m:
            die(f"rule {key}: no inline operator where {name} was")
        kind, arg = m.group(1), unquote_seclang(m.group(2))
        if kind == "pm":
            patterns = arg.split(" ")
        else:
            if not (arg.startswith("(?:") and arg.endswith(")")):
                die(f"rule {key}: inlined @rx is not the expected alternation")
            patterns = split_literals(arg[len("(?:"):-1])
        if digest(set(patterns)) != digest(set(entries(rules / name))):
            die(f"rule {key}: inlined {name} differs from the file")
        checked += 1
        if kind == "rx":
            behaves_like_pm(key, name, arg, entries(rules / name))
    if checked != sum(used.values()):
        die(f"checked {checked} inlined lists, expected {sum(used.values())}")
    size = sum(len(d) for d in out)
    print(f"CRS v4.30.0 ({COMMIT[:12]}): {len(confs)} files, {len(out)} directives, "
          f"{len(want)} rule ids, {checked} data references inlined from {len(used)} files "
          f"({sum(1 for n in used if any(' ' in p for p in entries(rules / n)))} as @rx), {size} bytes")
    for name in sorted(used):
        print(f"  {name}: {len(entries(rules / name))} entries, sha256 {digest(set(entries(rules / name)))[:16]}")


def inject(crs, setup):
    _, _, out, _ = generate(crs)
    pre = directives(Path(setup))
    if not pre:
        die(f"{setup} has no directives")
    text = sys.stdin.read()
    lines = text.split("\n")
    hits = [i for i, l in enumerate(lines) if l.strip() == f"- {PLACEHOLDER}"]
    if len(hits) != 1:
        die(f"expected one '- {PLACEHOLDER}' line in the manifest, found {len(hits)}")
    i = hits[0]
    indent = lines[i][: len(lines[i]) - len(lines[i].lstrip())]
    # One flow sequence of JSON strings: JSON is valid YAML, and keeps the
    # rules' backslashes and quotes exact.
    items = [json.dumps(d, ensure_ascii=False) for d in pre + out]
    lines[i] = indent + "- " + ("\n" + indent + "- ").join(items)
    sys.stdout.write("\n".join(lines))


def selftest():
    """The checks above must fail on a rewrite that changes what matches:
    case-folding non-ASCII, a dropped entry, a phrase split at a space."""
    pats = ["mozilla/5.0 (compatible; appscan;", "fuzz faster", "caf\u00e9 x"]
    good = "(?:" + "|".join(literal(p) for p in sorted(pats, key=lambda p: (-len(p), p))) + ")"
    behaves_like_pm("selftest", "good", good, pats)
    if split_literals(good[3:-1]) != sorted(pats, key=lambda p: (-len(p), p)):
        die("selftest: literals do not read back")
    bad = {
        "case-folds non-ASCII": "(?i)" + good,
        "drops an entry": "(?:" + "|".join(literal(p) for p in pats[:2]) + ")",
        "splits a phrase": "(?:mozilla/5\\.0|fuzz faster|caf\u00e9 x)",
    }
    for what, regex in bad.items():
        try:
            behaves_like_pm("selftest", what, regex, pats)
        except CheckFailed:
            continue
        die(f"selftest: a rewrite that {what} was not caught")
    print("selftest ok")


def main(argv):
    if len(argv) == 2 and argv[1] == "selftest":
        selftest()
    elif len(argv) == 3 and argv[1] == "check":
        check(argv[2])
    elif len(argv) == 4 and argv[1] == "inject":
        inject(argv[2], argv[3])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    try:
        main(sys.argv)
    except CheckFailed as e:
        sys.exit(f"crs430: {e}")
