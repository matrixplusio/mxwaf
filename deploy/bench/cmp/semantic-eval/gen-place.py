#!/usr/bin/env python3
# Puts labelled payloads into requests, one file per place a value can sit,
# for semantic-eval and crs-attrib. The payload is never changed, only where
# it goes, and never printed. Each payload is assigned to the development or
# the held-out set by a seeded hash of the payload alone, the same in every
# place and every data set, and the two go to separate files: held-out
# samples are for acceptance and are not looked at while tuning.
#
#   python3 -I gen-place.py --out DIR [--seed S] [--heldout 0.3] [--place P ...]
#       --source NAME CATEGORY FORMAT PATH [--source ...]
#
# CATEGORY is a category name of the engine (sqli, xss, command-injection,
# path-traversal, template-injection, ...) or `benign`. FORMAT says how PATH
# holds its payloads:
#   lines                every line is one payload, as it is
#   url-lines            URL-encoded query input, `+` for a blank; blank lines
#                        and lines starting with `#` are skipped
#   json:FIELD[:K=V]     a JSON array of objects: FIELD of those whose K is V
#
# Writes DIR/<name>.<place>[.heldout].hexl and DIR/labels.tsv: file, line,
# dataset, category, place, split, and the first 16 hex digits of the
# payload's SHA-256, to tell duplicates apart without the payload.
import argparse
import hashlib
import json
import os
import sys
import urllib.parse

# The engine's category names (`Category::name`), and the label for ordinary input.
CATEGORIES = ("sqli", "xss", "command-injection", "path-traversal", "template-injection",
              "php-java", "nosql", "ssrf", "xxe", "prototype-pollution", "header-injection",
              "protocol", "scanner", "session-fixation",
              "benign")
PLACES = ("get", "form", "json", "xml", "cookie-enc", "cookie-raw", "referer", "ua", "xhdr")

# What a browser sends: without these the rule set scores the tool as a scanner.
BROWSER = [
    ("host", "example.com"),
    ("user-agent", "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0"),
    ("accept", "text/html,application/json;q=0.9"),
    ("accept-language", "en-US,en;q=0.5"),
]


def raw(value):
    return value.encode("utf-8", "surrogateescape")


def hx(value):
    return (raw(value) if isinstance(value, str) else value).hex()


def line(method, target, body="", extra=(), ua=None):
    headers = [(k, ua if (k == "user-agent" and ua is not None) else v) for k, v in BROWSER]
    headers += list(extra)
    pairs = "".join(" %s:%s" % (hx(k), hx(v)) for k, v in headers)
    return "%s %s %s%s\n" % (hx(method), hx(target), hx(body), pairs)


def xml_text(value):
    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def request(place, value):
    """The request carrying `value` in `place`, as one hexl line."""
    query = urllib.parse.quote_plus(raw(value), safe="")
    encoded = urllib.parse.quote(raw(value), safe="")
    if place == "get":
        return line("GET", "/search?q=" + query)
    if place == "form":
        return line("POST", "/submit", "q=" + query,
                    [("content-type", "application/x-www-form-urlencoded")])
    if place == "json":
        body = json.dumps({"q": value}, ensure_ascii=False, separators=(",", ":"))
        return line("POST", "/api", body, [("content-type", "application/json")])
    if place == "xml":
        return line("POST", "/api", "<q>" + xml_text(value) + "</q>", [("content-type", "text/xml")])
    if place == "cookie-enc":
        return line("GET", "/", extra=[("cookie", "sid=abc123; q=" + encoded)])
    if place == "cookie-raw":
        return line("GET", "/", extra=[("cookie", "sid=abc123; q=" + value)])
    if place == "referer":
        return line("GET", "/", extra=[("referer", "https://example.com/search?q=" + encoded)])
    if place == "ua":
        return line("GET", "/", ua=value)
    if place == "xhdr":
        return line("GET", "/", extra=[("x-q", value)])
    raise ValueError("unknown place " + place)


def payloads(fmt, path):
    if fmt == "lines":
        with open(path, encoding="utf-8", errors="surrogateescape", newline="") as f:
            for text in f.read().split("\n"):
                text = text.rstrip("\r")
                if text:
                    yield text
    elif fmt == "url-lines":
        with open(path, encoding="utf-8", errors="surrogateescape") as f:
            for text in f:
                text = text.rstrip("\r\n")
                if text.strip() and not text.startswith("#"):
                    data = urllib.parse.unquote_to_bytes(text.replace("+", " "))
                    yield data.decode("utf-8", "surrogateescape")
    elif fmt.startswith("json:"):
        _, field, *cond = fmt.split(":", 2)
        key, _, want = cond[0].partition("=") if cond else ("", "", "")
        with open(path, encoding="utf-8") as f:
            for item in json.load(f):
                if (not key or str(item.get(key)) == want) and isinstance(item.get(field), str):
                    yield item[field]
    else:
        raise ValueError("unknown format " + fmt)


def split_of(seed, share, value):
    # The payload alone, not its data set: public sets share many payloads,
    # and one held out in one set must not be tuned on in another.
    digest = hashlib.sha256(raw(seed + "\0") + raw(value)).digest()
    return "heldout" if int.from_bytes(digest[:8], "big") / 2**64 < share else "dev"


def generate(out, sources, seed, share, places):
    os.makedirs(out, exist_ok=True)
    files, counts, summary = {}, {}, {}
    with open(os.path.join(out, "labels.tsv"), "w", encoding="utf-8") as labels:
        labels.write("# file\tline\tdataset\tcategory\tplace\tsplit\tpayload_sha256_16\n")
        for name, category, fmt, path in sources:
            for value in payloads(fmt, path):
                split = split_of(seed, share, value)
                digest = hashlib.sha256(raw(value)).hexdigest()[:16]
                for place in places:
                    stem = f"{name}.{place}" + (".heldout" if split == "heldout" else "")
                    if stem not in files:
                        files[stem] = open(os.path.join(out, stem + ".hexl"), "w", encoding="ascii")
                    files[stem].write(request(place, value))
                    counts[stem] = counts.get(stem, 0) + 1
                    labels.write(f"{stem}\t{counts[stem]}\t{name}\t{category}\t{place}\t{split}\t{digest}\n")
                key = (name, split)
                summary[key] = summary.get(key, 0) + 1
    for f in files.values():
        f.close()
    return summary


def main(argv):
    parser = argparse.ArgumentParser(description="Put labelled payloads into requests.")
    parser.add_argument("--out", required=True)
    parser.add_argument("--seed", default="mxwaf-semantic-s0")
    parser.add_argument("--heldout", type=float, default=0.3)
    parser.add_argument("--place", action="append", choices=PLACES)
    parser.add_argument("--source", action="append", nargs=4, required=True,
                        metavar=("NAME", "CATEGORY", "FORMAT", "PATH"))
    args = parser.parse_args(argv)
    if not 0 <= args.heldout < 1:
        parser.error("--heldout is a share from 0 up to 1")
    for name, category, *_ in args.source:
        if not name or any(c in name for c in "./\t\n "):
            parser.error(f"source name {name!r} may not hold `.`, `/` or blanks")
        if category not in CATEGORIES:
            parser.error(f"unknown category {category!r}; one of {', '.join(CATEGORIES)}")
    summary = generate(args.out, args.source, args.seed, args.heldout, args.place or list(PLACES))
    for (name, split), n in sorted(summary.items()):
        print(f"{name}\t{split}\t{n} payloads")


if __name__ == "__main__":
    main(sys.argv[1:])
